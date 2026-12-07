import io
import os
from pathlib import Path
import plistlib
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch, MagicMock
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import archives
import build_ipa
from ipa_plan import package_assets
from macho import ARM64, InvalidBinary, arm64, inspect_bytes

def make_deb(path, files, package="org.example.tweak"):
    def tar_bytes(entries):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as tar:
            for name, data in entries.items():
                item = tarfile.TarInfo(name)
                item.size = len(data)
                item.mode = 0o644
                tar.addfile(item, io.BytesIO(data))
        return stream.getvalue()
    members = {"debian-binary": b"2.0\n",
               "control.tar.gz": tar_bytes({"control": f"Package: {package}\nVersion: 1.0\n".encode()}),
               "data.tar.gz": tar_bytes(files)}
    with path.open("wb") as f:
        f.write(b"!<arch>\n")
        for name, data in members.items():
            header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n"
            f.write(header.encode() + data + (b"\n" if len(data) % 2 else b""))


def string_command(command, value):
    head = 12 if command == 0x8000001C else 24
    text = value.encode() + b"\0"
    size = (head + len(text) + 7) // 8 * 8
    return struct.pack("<III", command, size, head) + bytes(head - 12) + text + bytes(size - head - len(text))


def binary(*, dependencies=(), rpaths=(), encrypted=False, subtype=0, kind=6, minimum=0xF0000, platform=2, cpu=ARM64):
    commands = [struct.pack("<6I", 0x32, 24, platform, minimum, minimum, 0)]
    commands += [string_command(0xC, d) for d in dependencies]
    commands += [string_command(0x8000001C, r) for r in rpaths]
    if encrypted:
        commands.append(struct.pack("<6I", 0x2C, 24, 0, 0, 1, 0))
    commands = b"".join(commands)
    count = 1 + len(dependencies) + len(rpaths) + int(encrypted)
    return struct.pack("<8I", 0xFEEDFACF, cpu, subtype, kind, count, len(commands), 0, 0) + commands


class MachOTests(unittest.TestCase):
    def test_injection_requires_loads_in_every_slice(self):
        a = binary(kind=2, dependencies=("@rpath/Tweak.dylib",), rpaths=("@executable_path/Frameworks",))
        b = binary(kind=2, subtype=2, rpaths=("@executable_path/Frameworks",))
        fat = struct.pack(">II", 0xCAFEBABE, 2)
        fat += struct.pack(">5I", ARM64, 0, 48, len(a), 0)
        fat += struct.pack(">5I", ARM64, 2, 48 + len(a), len(b), 0)
        with tempfile.TemporaryDirectory() as td:
            app = Path(td)
            (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "Main"}))
            (app / "Main").write_bytes(fat + a + b)
            with self.assertRaisesRegex(ValueError, "expected load commands"):
                build_ipa.verify_injection(app, ["@rpath/Tweak.dylib"])

    def test_inspects_device_architecture_dependencies_and_minimum(self):
        info = arm64(inspect_bytes(binary(dependencies=("@rpath/A.dylib",))), "test")
        self.assertEqual(info["minimum_os"], "15.0.0")
        self.assertEqual(info["dependencies"][0]["path"], "@rpath/A.dylib")

    def test_rejects_encryption_arm64e_and_simulator(self):
        for args in ({"encrypted": True}, {"subtype": 2}, {"platform": 7}):
            with self.subTest(args=args), self.assertRaises(InvalidBinary):
                arm64(inspect_bytes(binary(**args)), "test")

    def test_checks_every_fat_slice_for_encryption(self):
        a, b = binary(), binary(subtype=2, encrypted=True)
        data = struct.pack(">II", 0xCAFEBABE, 2)
        data += struct.pack(">5I", ARM64, 0, 48, len(a), 0)
        data += struct.pack(">5I", ARM64, 2, 48 + len(a), len(b), 0)
        with self.assertRaisesRegex(InvalidBinary, "encrypted"):
            arm64(inspect_bytes(data + a + b), "fat")

    def test_truncated_tables_fail(self):
        for raw in (binary()[:12], binary()[:-1], b"\xca\xfe\xba\xbe" + struct.pack(">I", 200)):
            with self.assertRaises(InvalidBinary):
                inspect_bytes(raw)

    def test_invalid_command_size_fails(self):
        raw = bytearray(binary())
        struct.pack_into("<I", raw, 36, 0)
        with self.assertRaises(InvalidBinary):
            inspect_bytes(raw)

    def test_install_name_is_not_a_dependency(self):
        raw = bytearray(binary())
        cmd = string_command(0xD, "/Library/MobileSubstrate/DynamicLibraries/Test.dylib")
        struct.pack_into("<II", raw, 16, 2, len(raw) - 32 + len(cmd))
        result = inspect_bytes(bytes(raw) + cmd)[0]
        self.assertEqual(result["dependencies"], [])
        self.assertIn("MobileSubstrate", result["install_name"])


class ArchiveTests(unittest.TestCase):
    def test_zip_rejects_traversal_and_symlink(self):
        for name, mode in (("../outside", 0), ("Payload/App.app/link", stat.S_IFLNK | 0o777)):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                with zipfile.ZipFile(root / "a.ipa", "w") as z:
                    info = zipfile.ZipInfo(name)
                    info.external_attr = mode << 16
                    z.writestr(info, "x")
                with self.assertRaises(ValueError):
                    archives.extract_ipa(root / "a.ipa", root / "out")

    def test_zip_rejects_case_collisions(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with zipfile.ZipFile(root / "a.ipa", "w") as z:
                z.writestr("Payload/A.app/Info.plist", "x")
                z.writestr("Payload/A.app/info.plist", "y")
            with self.assertRaisesRegex(ValueError, "colliding"):
                archives.extract_ipa(root / "a.ipa", root / "out")

    def test_tar_rejects_hardlink_and_traversal(self):
        for name, kind in (("../outside", tarfile.REGTYPE), ("link", tarfile.LNKTYPE)):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w") as tar:
                item = tarfile.TarInfo(name)
                item.type = kind
                item.linkname = "outside"
                tar.addfile(item)
            with tempfile.TemporaryDirectory() as td, self.assertRaises(ValueError):
                archives.extract_tar("data.tar", stream.getvalue(), Path(td))

    def test_archive_size_limit(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with zipfile.ZipFile(root / "a.ipa", "w") as z:
                z.writestr("Payload/A.app/data", "ab")
            with patch.object(archives, "MAX_EXPANDED", 1), self.assertRaises(ValueError):
                archives.extract_ipa(root / "a.ipa", root / "out")

    def test_valid_ipa_layout(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with zipfile.ZipFile(root / "a.ipa", "w") as z:
                z.writestr("Payload/A.app/Info.plist", plistlib.dumps({"CFBundleExecutable": "A"}))
                z.writestr("Payload/A.app/A", binary(kind=2))
                z.writestr("iTunesMetadata.plist", "ignored")
            app = archives.extract_ipa(root / "a.ipa", root / "out")
            self.assertEqual(app.name, "A.app")
            self.assertFalse((root / "out" / "iTunesMetadata.plist").exists())

    def test_zstd_tar_support(self):
        try:
            import zstandard
        except ImportError:
            self.skipTest("zstandard build dependency not installed")
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as tar:
            item = tarfile.TarInfo("resource.txt")
            item.size = 2
            tar.addfile(item, io.BytesIO(b"ok"))
        with tempfile.TemporaryDirectory() as td:
            archives.extract_tar("data.tar.zst", zstandard.ZstdCompressor().compress(stream.getvalue()), Path(td))
            self.assertEqual((Path(td) / "resource.txt").read_bytes(), b"ok")


class InputAndPackageTests(unittest.TestCase):
    def test_output_name_defaults_and_rejects_paths(self):
        for value, expected in (("", "Injected-unsigned.ipa"), ("  ", "Injected-unsigned.ipa"),
                                ("My App", "My App.ipa"), ("Custom.ipa", "Custom.ipa")):
            with self.subTest(value=value), patch.dict(os.environ, {"IPA_NAME": value}):
                self.assertEqual(build_ipa.output_name(), expected)
        for value in ("../outside", "dir/file", "dir\\file", "name\nother", "*.ipa", "x" * 121):
            with self.subTest(value=value), patch.dict(os.environ, {"IPA_NAME": value}), self.assertRaises(ValueError):
                build_ipa.output_name()

    def test_deb_needs_a_library_but_filter_problems_are_warnings(self):
        for library in (False, True):
            with self.subTest(library=library), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                files = {"Library/Test.plist": b"invalid plist"}
                if library:
                    files["Library/Test.dylib"] = binary()
                make_deb(root / "input.deb", files)
                report = {"packages": []}
                if library:
                    assets = package_assets(root / "input.deb", root / "unpack", {}, "Main", report)
                    self.assertEqual(len(assets), 1)
                    self.assertIn("optional tweak filter", report["compatibility_warnings"][0])
                else:
                    with self.assertRaisesRegex(ValueError, "no injectable"):
                        package_assets(root / "input.deb", root / "unpack", {}, "Main", report)

    def test_input_selection(self):
        custom = "https://example.com/custom.deb"
        for checkbox, link, expected in (("true", "", build_ipa.CERCUBE_LATEST_URL),
                                         ("true", "invalid", build_ipa.CERCUBE_LATEST_URL),
                                         ("false", custom, custom),
                                         ("false", "", None), ("invalid", custom, None)):
            with self.subTest(checkbox=checkbox, link=link), patch.dict(os.environ, {
                    "USE_LATEST_CERCUBE": checkbox, "TWEAK_URL": link}):
                if expected:
                    self.assertEqual(build_ipa.selected_tweak_source(), expected)
                else:
                    with self.assertRaises(ValueError):
                        build_ipa.selected_tweak_source()

    def test_download_errors_are_bounded_and_redacted(self):
        url = "https://example.com/file?secret=private-token"
        cases = [(b"ok", "2", 10, None), (b"", "0", 10, "empty"),
                 (b"short", "9", 10, "incomplete"), (b"large", None, 1, "exceeds")]
        for payload, length, limit, error in cases:
            with self.subTest(error=error), tempfile.TemporaryDirectory() as td:
                response = io.BytesIO(payload)
                response.headers = {"Content-Length": length} if length else {}
                opener = MagicMock()
                opener.open.return_value = response
                dest = Path(td) / "download"
                with patch.object(build_ipa.urllib.request, "build_opener", return_value=opener), patch.object(build_ipa, "MAX_DOWNLOAD", limit):
                    if error:
                        with self.assertRaisesRegex(ValueError, error):
                            build_ipa.download(url, dest)
                    else:
                        build_ipa.download(url, dest)
                        self.assertEqual(dest.read_bytes(), payload)
        with tempfile.TemporaryDirectory() as td, patch.object(build_ipa.urllib.request, "build_opener") as factory:
            factory.return_value.open.side_effect = build_ipa.urllib.error.HTTPError(url, 403, url, {}, None)
            with self.assertRaisesRegex(ValueError, "HTTP 403") as caught:
                build_ipa.download(url, Path(td) / "download")
            self.assertNotIn("private-token", str(caught.exception))
        with self.assertRaises(ValueError):
            build_ipa.HTTPSRedirect().redirect_request(None, None, 302, "", {}, "http://example.com/file")

    def test_rejects_unsafe_urls_and_paths(self):
        for value in ("http://example.com/a", "file:///etc/passwd", "https://user:pass@example.com/a", "https://example.com/\nx"):
            with self.assertRaises(ValueError):
                build_ipa.https_url(value)

    def test_generic_package_library_resource_and_filter(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "generic.deb"
            make_deb(source, {"Library/Example.dylib": binary(),
                              "Library/Example.plist": plistlib.dumps({"Filter": {"Bundles": ["org.example.app"]}}),
                              "Library/Example.bundle/resource.txt": b"resource"})
            report = {"packages": []}
            assets = package_assets(source, root / "unpack", {"CFBundleIdentifier": "org.example.app"}, "Example", report)
            self.assertEqual({p.name for p in assets}, {"Example.dylib", "Example.bundle"})
            self.assertEqual(report["packages"][0]["Package"], "org.example.tweak")
            self.assertEqual(report.get("compatibility_warnings", []), [])


class GenericInjectionTests(unittest.TestCase):
    def run_fixture(self, root, *, fault=None):
        app = root / "base" / "Payload" / "Example.app"
        app.mkdir(parents=True)
        info = {"CFBundleExecutable": "Main", "CFBundleIdentifier": "org.example.app",
                "CFBundleShortVersionString": "1.0", "MinimumOSVersion": "14.0"}
        (app / "Info.plist").write_bytes(plistlib.dumps(info))
        (app / "Main").write_bytes(binary(kind=2, minimum=0xE0000))
        (app / "Watch").mkdir()
        (app / "Watch" / "keep.txt").write_text("preserve")
        ipa = root / "base.ipa"
        with zipfile.ZipFile(ipa, "w") as z:
            for p in app.rglob("*"):
                if p.is_file():
                    z.write(p, p.relative_to(root / "base").as_posix())
        dylib = binary(dependencies=("/usr/lib/libUnprovidedDependency.dylib",))
        make_deb(root / "generic.deb", {
            "Library/Tweak.dylib": dylib,
            "Library/Tweak.plist": plistlib.dumps({"Filter": {"Bundles": ["org.example.different"]}}),
            "Library/Example.bundle/resource.txt": b"bundle data",
            "Library/Application Support/loose.txt": b"loose data"})
        (root / "dist").mkdir()
        (root / "work").mkdir()
        def fake_cyan(args):
            self.assertEqual(args[0], "cyan")
            output = Path(args[args.index("-o") + 1])
            shutil.copytree(Path(args[args.index("-i") + 1]), output)
            (output / "Frameworks").mkdir()
            for asset in args[args.index("-f") + 1:]:
                dest = output / ("Frameworks" if asset.suffix == ".dylib" else "") / asset.name
                (shutil.copytree if asset.is_dir() else shutil.copyfile)(asset, dest)
            if fault != "missing_load":
                (output / "Main").write_bytes(binary(kind=2, minimum=0xE0000, dependencies=("@rpath/Tweak.dylib",), rpaths=("@executable_path/Frameworks",)))
            if fault == "lost_resource":
                (output / "Example.bundle" / "resource.txt").unlink()
            elif fault == "lost_extension":
                (output / "Watch" / "keep.txt").unlink()
            elif fault == "identity":
                (output / "Info.plist").write_bytes(plistlib.dumps({**info, "CFBundleIdentifier": "changed"}))
            elif fault == "lost_slice":
                (output / "Main").write_bytes(binary(kind=2, subtype=2))
            return ""
        report = {"inputs": [], "packages": []}
        env = {"IPA_URL": "https://fixture.invalid/input.ipa",
               "TWEAK_URL": "https://fixture.invalid/tweak.deb", "USE_LATEST_CERCUBE": "false"}
        def fixture_download(url, dest):
            shutil.copyfile(ipa if url == env["IPA_URL"] else root / "generic.deb", dest)
        with patch.object(build_ipa, "ROOT", root), patch.dict(os.environ, env), patch.object(build_ipa, "command", side_effect=fake_cyan), patch.object(
                build_ipa, "download", side_effect=fixture_download), patch.object(build_ipa, "entitlement_snapshot", return_value={}):
            build_ipa.build(root / "work", report)
        return report

    def test_packages_generic_tweak_with_warnings(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            report = self.run_fixture(root)
            self.assertTrue(report["status"].startswith("injection-verified"))
            warnings = " ".join(report["compatibility_warnings"])
            self.assertIn("does not match", warnings)
            self.assertIn("Unsupported DEB files were skipped", warnings)
            with zipfile.ZipFile(root / "dist" / "Injected-unsigned.ipa") as z:
                info = plistlib.loads(z.read("Payload/Example.app/Info.plist"))
                self.assertEqual(info["MinimumOSVersion"], "14.0")
                self.assertIn("Payload/Example.app/Watch/keep.txt", z.namelist())
                self.assertEqual(z.read("Payload/Example.app/Example.bundle/resource.txt"), b"bundle data")
                self.assertFalse(any("DebResources" in name for name in z.namelist()))
            self.assertIn("Library/Application Support/loose.txt", report["skipped_files"])
            self.assertEqual(report["output"]["sha256"], build_ipa.sha256(root / "dist" / "Injected-unsigned.ipa"))

    def test_injection_or_preservation_failures_withhold_output(self):
        for fault, error in (("missing_load", "runpath|expected load commands"),
                             ("lost_resource", "Missing/changed"),
                             ("lost_extension", "Missing/changed"),
                             ("identity", "Missing/changed"),
                             ("lost_slice", "architecture slices")):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                with self.assertRaisesRegex(ValueError, error):
                    self.run_fixture(root, fault=fault)
                self.assertFalse((root / "dist" / "Injected-unsigned.ipa").exists())

    def test_failed_build_removes_artifacts_and_writes_diagnostics(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dist = root / "dist"
            dist.mkdir()
            for name in ("Injected-unsigned.ipa", "SHA256SUMS.txt"):
                (dist / name).write_text("stale")
            def fail(*args):
                (dist / "Injected-unsigned.ipa").write_text("partial output")
                raise ValueError("injection failed")
            with patch.object(build_ipa, "ROOT", root), patch.object(build_ipa.sys, "platform", "darwin"), patch.object(build_ipa, "build", side_effect=fail), patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
                self.assertEqual(build_ipa.main(), 1)
            self.assertFalse((dist / "Injected-unsigned.ipa").exists())
            self.assertFalse((dist / "SHA256SUMS.txt").exists())
            self.assertIn("injection failed", (dist / "build-report.json").read_text())


if __name__ == "__main__":
    unittest.main()
