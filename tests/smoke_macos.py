"""Real Cyan/native-tool packaging smoke test; not a device runtime test."""
import json
import os
from pathlib import Path
import plistlib
import shutil
import sys
import tempfile
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_ipa
from test_validation import make_deb


def main():
    if sys.platform != "darwin":
        sys.exit("This native-tool smoke test requires macOS + Xcode")
    with tempfile.TemporaryDirectory() as td:
        # Deliberately retain macOS's /var alias to exercise the hosted path.
        root = Path(td)
        (root / "dist").mkdir()
        app = root / "fixture" / "Payload" / "Fixture.app"
        app.mkdir(parents=True)
        info = {"CFBundleExecutable": "Fixture", "CFBundleIdentifier": "org.example.fixture",
                "CFBundleShortVersionString": "1.0", "CFBundleVersion": "1",
                "CFBundlePackageType": "APPL", "MinimumOSVersion": "15.0"}
        (app / "Info.plist").write_bytes(plistlib.dumps(info))
        source = root / "main.c"
        sdk = build_ipa.command(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"]).strip()

        def compile_binary(output, code, *flags):
            source.write_text(code)
            slices = []
            for arch in ("arm64", "arm64e"):
                thin = root / (output.name + "-" + arch)
                build_ipa.command(["xcrun", "clang", "-target", arch + "-apple-ios15.0",
                                   "-isysroot", sdk, "-Wl,-headerpad_max_install_names",
                                   *flags, source, "-o", thin])
                slices.append(thin)
            build_ipa.command(["xcrun", "lipo", "-create", *slices, "-output", output])

        compile_binary(app / "Fixture", "int main(void) { return 0; }\n")
        extension = app / "PlugIns" / "Example.appex"
        extension.mkdir(parents=True)
        (extension / "Info.plist").write_bytes(plistlib.dumps({**info, "CFBundleIdentifier": "org.example.fixture.extension"}))
        shutil.copyfile(app / "Fixture", extension / "Fixture")
        watch = app / "Watch" / "Companion.app"
        watch.mkdir(parents=True)
        (watch / "Info.plist").write_bytes(plistlib.dumps({
            **info, "CFBundleIdentifier": "org.example.fixture.watch", "CFBundleExecutable": "Companion",
            "CFBundleSupportedPlatforms": ["WatchOS"], "MinimumOSVersion": "8.0",
            "WKCompanionAppBundleIdentifier": "org.example.fixture", "WKWatchKitApp": True}))
        watch_sdk = build_ipa.command(["xcrun", "--sdk", "watchos", "--show-sdk-path"]).strip()
        build_ipa.command(["xcrun", "clang", "-target", "arm64_32-apple-watchos8.0", "-isysroot", watch_sdk,
                           source, "-o", watch / "Companion"])
        build_ipa.command(["codesign", "--force", "--sign", "-", watch])
        entitlements = root / "entitlements.plist"
        entitlements.write_bytes(plistlib.dumps({"application-identifier": "EXAMPLE.org.example.fixture"}))
        build_ipa.command(["codesign", "--force", "--sign", "-", "--entitlements", entitlements, app])
        assert build_ipa.entitlement_snapshot(app), "Fixture must exercise entitlement preservation"
        framework = root / "Helper"
        compile_binary(framework, "int example_helper(void) { return 7; }\n",
                       "-dynamiclib", "-Wl,-install_name,@rpath/Helper.framework/Helper")
        support_stub = root / "libsubstrate.dylib"
        compile_binary(support_stub, "int fixture_stub(void) { return 0; }\n",
                       "-dynamiclib", "-Wl,-install_name,@rpath/libsubstrate.dylib")
        library = root / "Example.dylib"
        compile_binary(library, "extern int example_helper(void); int example_tweak(void) { return example_helper(); }\n",
                       "-dynamiclib", "-Wl,-install_name,@rpath/Example.dylib", framework,
                       "-Wl,-needed_library," + str(support_stub))
        package = root / "Example.deb"
        make_deb(package, {"Library/Example.dylib": library.read_bytes(),
                           "Library/Example.plist": b'<?xml version="1.0"?><plist><dict></plist>',
                           "Applications/Other.app/Frameworks/Private.dylib": library.read_bytes(),
                           "Library/Example.bundle/resource.txt": b"smoke test resource"})
        helper = root / "Helper.deb"
        make_deb(helper, {"Library/Helper.framework/Helper": framework.read_bytes(),
                          "Library/Helper.framework/Info.plist": plistlib.dumps({"CFBundleExecutable": "Helper"})},
                 package="org.example.helper")
        fixture = root / "fixture.ipa"
        with zipfile.ZipFile(fixture, "w") as z:
            for p in app.rglob("*"):
                if p.is_file():
                    z.write(p, p.relative_to(root / "fixture").as_posix())
        preview = Path(build_ipa.__file__).with_name("preview_ipa.py")
        preview_report = json.loads(build_ipa.command([sys.executable, preview, "--ipa", fixture, "--deb", package,
                                                        "--deb", helper, "--json"]))
        sources = {"https://fixture.invalid/input.ipa": fixture, "https://fixture.invalid/tweak.deb": package,
                   "https://fixture.invalid/helper.deb": helper}
        event = root / "event.json"
        event.write_text(json.dumps({"inputs": {"ipa_url": "https://fixture.invalid/input.ipa",
                                                "extra_deb_urls": "https://fixture.invalid/helper.deb"}}))
        env = {"IPA_BUILDER_EVENT_PATH": str(event), "TWEAK_URL": "https://fixture.invalid/tweak.deb",
               "USE_LATEST_CERCUBE": "false", "IPA_SHA256": build_ipa.sha256(fixture),
               "DEB_SHA256": " ".join(build_ipa.sha256(p) for p in (package, helper)),
               "IPA_NAME": "Custom Fixture", "GITHUB_OUTPUT": str(root / "step-output"),
               "GITHUB_STEP_SUMMARY": ""}
        def fixture_download(url, dest):
            shutil.copyfile(sources[url], dest)
        with patch.object(build_ipa, "ROOT", root), patch.dict(os.environ, env), patch.object(
                build_ipa, "download", side_effect=fixture_download):
            assert build_ipa.main() == 0, "Native build failed"
        report = json.loads((root / "dist" / "build-report.json").read_text())
        assert set(report["injected_load_commands"]) == {"@rpath/Example.dylib", "@rpath/Helper.framework/Helper"}
        assert report["injected_load_commands"] == preview_report["planned_load_commands"]
        assert report["packages"] == preview_report["packages"]
        substrate = "Frameworks/CydiaSubstrate.framework"
        assert preview_report["possible_cyan_frameworks"] == {substrate: ["Frameworks/Example.dylib"]}
        assert report["added_cyan_frameworks"] == [substrate]
        assert all(row["checksum_matches"] for row in report["inputs"])
        assert any("optional tweak filter" in warning for warning in report["compatibility_warnings"])
        assert not any("Watch/" in warning for warning in report["compatibility_warnings"])
        injected = next(row for row in report["binaries"] if row["file"] == "Frameworks/Example.dylib")
        assert all(any(dep["path"] == "@rpath/Helper.framework/Helper" for dep in s["dependencies"])
                   for s in injected["slices"])
        assert report["verified_resource_files"] == 2
        assert report["status"].startswith("injection-verified")
        assert report["output"]["name"] == "Custom Fixture.ipa"
        assert (root / "step-output").read_text().strip() == "ipa_path=dist/Custom Fixture.ipa"
        assert (root / "dist" / "SHA256SUMS.txt").read_text().strip().endswith("  Custom Fixture.ipa")
        with zipfile.ZipFile(root / "dist" / "Custom Fixture.ipa") as z:
            assert "Payload/Fixture.app/" + substrate + "/CydiaSubstrate" in z.namelist()
            assert z.read("Payload/Fixture.app/Example.bundle/resource.txt") == b"smoke test resource"
            assert z.read("Payload/Fixture.app/PlugIns/Example.appex/Fixture") == (extension / "Fixture").read_bytes()
            assert z.read("Payload/Fixture.app/Watch/Companion.app/Companion") == (watch / "Companion").read_bytes()
            assert not any("Private.dylib" in name for name in z.namelist())
        print(json.dumps({"result": "native packaging smoke test passed", "resources": report["verified_resource_files"]}))


if __name__ == "__main__":
    main()
