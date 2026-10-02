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
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import archives
import build_ipa
from macho import ARM64, InvalidBinary, arm64, audit_dependencies, inspect_bytes, inspect_file, version_tuple

def make_deb(path, files):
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
               "control.tar.gz": tar_bytes({"control": b"Package: org.example.tweak\nVersion: 1.0\n"}),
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


def binary(*, dependencies=(), rpaths=(), encrypted=False, subtype=0, kind=6, minimum=0xF0000, platform=2):
    commands = [struct.pack("<6I", 0x32, 24, platform, minimum, minimum, 0)]
    commands += [string_command(0xC, d) for d in dependencies]
    commands += [string_command(0x8000001C, r) for r in rpaths]
    if encrypted:
        commands.append(struct.pack("<6I", 0x2C, 24, 0, 0, 1, 0))
    commands = b"".join(commands)
    count = 1 + len(dependencies) + len(rpaths) + int(encrypted)
    return struct.pack("<8I", 0xFEEDFACF, ARM64, subtype, kind, count, len(commands), 0, 0) + commands


class MachOTests(unittest.TestCase):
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

    def test_version_comparison(self):
        self.assertEqual(version_tuple("15"), version_tuple("15.0.0"))
        self.assertGreater(version_tuple("18.10"), version_tuple("18.9"))
        with self.assertRaises(ValueError):
            version_tuple("15.beta")

    def test_dependency_resolution_and_missing_transitive_library(self):
        with tempfile.TemporaryDirectory() as td:
            app = Path(td)
            main, tweak, dependency = app / "Main", app / "Frameworks" / "Tweak.dylib", app / "Frameworks" / "Helper.dylib"
            tweak.parent.mkdir()
            main.write_bytes(binary(kind=2, dependencies=("@rpath/Tweak.dylib",), rpaths=("@executable_path/Frameworks",)))
            tweak.write_bytes(binary(dependencies=("@loader_path/Helper.dylib",)))
            dependency.write_bytes(binary(dependencies=("/usr/lib/libSystem.B.dylib",)))
            inventory = [(p, inspect_file(p)) for p in (main, tweak, dependency)]
            self.assertEqual(audit_dependencies(app, main, inventory), 3)
            with self.assertRaisesRegex(InvalidBinary, "unresolved dependency"):
                audit_dependencies(app, main, inventory[:-1])

    def test_jailbreak_library_is_not_treated_as_system(self):
        with tempfile.TemporaryDirectory() as td:
            app = Path(td)
            main = app / "Main"
            for path in ("/usr/lib/libsubstrate.dylib", "/usr/lib/librocketbootstrap.dylib", "/var/jb/usr/lib/libroot.dylib"):
                main.write_bytes(binary(kind=2, dependencies=(path,)))
                with self.subTest(path=path), self.assertRaisesRegex(InvalidBinary, "unresolved dependency"):
                    audit_dependencies(app, main, [(main, inspect_file(main))])

    def test_extension_does_not_inherit_main_runpaths(self):
        with tempfile.TemporaryDirectory() as td:
            app = Path(td)
            main, ext, helper = app / "Main", app / "PlugIns" / "X.appex" / "X", app / "Frameworks" / "Helper.dylib"
            ext.parent.mkdir(parents=True)
            helper.parent.mkdir()
            main.write_bytes(binary(kind=2, rpaths=("@executable_path/Frameworks",)))
            ext.write_bytes(binary(kind=2, dependencies=("@rpath/Helper.dylib",)))
            helper.write_bytes(binary())
            with self.assertRaises(InvalidBinary):
                audit_dependencies(app, main, [(p, inspect_file(p)) for p in (main, ext, helper)])

    def test_install_name_is_not_a_dependency(self):
        raw = bytearray(binary())
        cmd = string_command(0xD, "/Library/MobileSubstrate/DynamicLibraries/Test.dylib")
        struct.pack_into("<II", raw, 16, 2, len(raw) - 32 + len(cmd))
        result = inspect_bytes(bytes(raw) + cmd)[0]
        self.assertEqual(result["dependencies"], [])
        self.assertIn("MobileSubstrate", result["install_name"])

    def test_swift_runtime_resolves_via_system_runpath(self):
        with tempfile.TemporaryDirectory() as td:
            app = Path(td)
            main = app / "Main"
            main.write_bytes(binary(kind=2, dependencies=("@rpath/libswiftCore.dylib",), rpaths=("/usr/lib/swift",)))
            self.assertEqual(audit_dependencies(app, main, [(main, inspect_file(main))]), 1)

    def test_missing_weak_tweak_is_not_silently_accepted(self):
        with tempfile.TemporaryDirectory() as td:
            app = Path(td)
            main = app / "Main"
            raw = bytearray(binary(kind=2))
            cmd = string_command(0x80000018, "@rpath/Missing.dylib")
            struct.pack_into("<II", raw, 16, 2, len(raw) - 32 + len(cmd))
            main.write_bytes(bytes(raw) + cmd)
            with self.assertRaisesRegex(InvalidBinary, "unresolved dependency"):
                audit_dependencies(app, main, [(main, inspect_file(main))])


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
    def test_rejects_unsafe_urls_and_paths(self):
        for value in ("http://example.com/a", "file:///etc/passwd", "https://user:pass@example.com/a", "https://example.com/\nx"):
            with self.assertRaises(ValueError):
                build_ipa.https_url(value)
        with self.assertRaises(ValueError):
            build_ipa.repo_file("../outside.deb")

    def test_hash_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.deb").write_bytes(b"test")
            with patch.object(build_ipa, "ROOT", root), self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                build_ipa.acquire("a.deb", "0" * 64, root / "copy.deb", "test", {"inputs": []})

    def test_generic_package_library_resource_and_filter(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "generic.deb"
            make_deb(source, {"Library/Example.dylib": binary(),
                              "Library/Example.plist": plistlib.dumps({"Filter": {"Bundles": ["org.example.app"]}}),
                              "Library/Example.bundle/resource.txt": b"resource"})
            report = {"packages": [], "filters": []}
            assets = build_ipa.package_assets(source, root / "unpack", {"CFBundleIdentifier": "org.example.app"}, "Example", report)
            self.assertEqual({p.name for p in assets}, {"Example.dylib", "Example.bundle"})
            self.assertEqual(report["filters"][0]["filter"]["Bundles"], ["org.example.app"])
            self.assertEqual(report["packages"][0]["Package"], "org.example.tweak")
            self.assertEqual(report.get("compatibility_warnings", []), [])

    def test_latest_cercube_checkbox_selects_endpoint(self):
        with patch.dict(os.environ, {"USE_LATEST_CERCUBE": "true", "TWEAK_URL": "", "TWEAK_PATH": ""}):
            self.assertEqual(build_ipa.selected_tweak_source(), "https://apt.cercube.com/download/rootful/latest")

    def test_latest_cercube_overrides_custom_link(self):
        with patch.dict(os.environ, {"USE_LATEST_CERCUBE": "true", "TWEAK_URL": "https://example.com/other.deb"}):
            self.assertEqual(build_ipa.selected_tweak_source(), build_ipa.CERCUBE_LATEST_URL)

    def test_unchecked_cercube_uses_custom_link(self):
        with patch.dict(os.environ, {"USE_LATEST_CERCUBE": "false", "TWEAK_URL": "https://example.com/custom.deb"}):
            self.assertEqual(build_ipa.selected_tweak_source(), "https://example.com/custom.deb")

    def test_invalid_checkbox_value_rejected(self):
        with patch.dict(os.environ, {"USE_LATEST_CERCUBE": "invalid"}), self.assertRaises(ValueError):
            build_ipa.selected_tweak_source()

    def test_filter_mismatch_blocks_only_strict_mode(self):
        with tempfile.TemporaryDirectory() as td, self.assertRaisesRegex(ValueError, "does not match"):
            root = Path(td)
            package = root / "generic.deb"
            make_deb(package, {"Library/Test.dylib": binary(), "Library/Test.plist": plistlib.dumps({"Filter": {"Bundles": ["org.example.target"]}})})
            build_ipa.package_assets(package, root / "unpack", {"CFBundleIdentifier": "com.example.other"}, "Other",
                                     {"packages": [], "filters": [], "options": {"validation_mode": "strict"}})


class GenericInjectionTests(unittest.TestCase):
    def run_fixture(self, root, *, mode="report", inject=True):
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
        (root / "builder.json").write_text('{"extra_tweaks": []}')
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
            if inject:
                (output / "Main").write_bytes(binary(kind=2, minimum=0xE0000, dependencies=("@rpath/Tweak.dylib",), rpaths=("@executable_path/Frameworks",)))
            return ""
        report = {"inputs": [], "packages": [], "filters": []}
        env = {"IPA_URL": "https://fixture.invalid/input.ipa", "TWEAK_PATH": "generic.deb", "TWEAK_URL": "",
               "TWEAK_SHA256": "", "IPA_SHA256": "", "TARGET_IOS": "14.0", "EXPECTED_APP_VERSION": "",
               "REMOVE_EXTENSIONS": "false", "VALIDATION_MODE": mode, "USE_LATEST_CERCUBE": "false"}
        with patch.object(build_ipa, "ROOT", root), patch.dict(os.environ, env), patch.object(build_ipa, "command", side_effect=fake_cyan), patch.object(
                build_ipa, "download", side_effect=lambda url, dest: shutil.copyfile(ipa, dest)), patch.object(build_ipa, "entitlement_snapshot", return_value={}):
            build_ipa.build(root / "work", report)
        return report

    def test_report_mode_packages_generic_tweak_despite_compatibility_findings(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            report = self.run_fixture(root)
            self.assertTrue(report["status"].startswith("injection-verified"))
            warnings = " ".join(report["compatibility_warnings"])
            self.assertIn("does not match", warnings)
            self.assertIn("unresolved dependency", warnings)
            self.assertIn("newer than target", warnings)
            with zipfile.ZipFile(root / "dist" / "Injected-unsigned.ipa") as z:
                info = plistlib.loads(z.read("Payload/Example.app/Info.plist"))
                self.assertEqual(info["MinimumOSVersion"], "14.0")
                self.assertIn("Payload/Example.app/Watch/keep.txt", z.namelist())
                self.assertEqual(z.read("Payload/Example.app/Example.bundle/resource.txt"), b"bundle data")
                with zipfile.ZipFile(io.BytesIO(z.read("Payload/Example.app/DebResources/package-0.zip"))) as payload:
                    self.assertEqual(payload.read("Library/Application Support/loose.txt"), b"loose data")

    def test_missing_injection_still_fails_in_report_mode(self):
        with tempfile.TemporaryDirectory() as td, self.assertRaisesRegex(ValueError, "runpath|expected load commands"):
            self.run_fixture(Path(td), inject=False)

    def test_strict_mode_still_rejects_mismatched_filter(self):
        with tempfile.TemporaryDirectory() as td, self.assertRaisesRegex(ValueError, "does not match"):
            self.run_fixture(Path(td), mode="strict")

    def test_no_implicit_cercube_selection(self):
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {"IPA_URL": "https://fixture.invalid/input.ipa", "TWEAK_PATH": "", "TWEAK_URL": "", "USE_LATEST_CERCUBE": "false"}), self.assertRaisesRegex(ValueError, "Enter a DEB download link or select Use latest Cercube"):
            build_ipa.build(Path(td), {})


if __name__ == "__main__":
    unittest.main()
