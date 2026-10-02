"""Real Cyan/native-tool packaging smoke test; not a device runtime test."""
import json
import os
from pathlib import Path
import plistlib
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
        root = Path(td)
        (root / "dist").mkdir()
        (root / "builder.json").write_text('{"extra_tweaks": []}')
        app = root / "fixture" / "Payload" / "Fixture.app"
        app.mkdir(parents=True)
        (app / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleExecutable": "Fixture", "CFBundleIdentifier": "org.example.fixture",
            "CFBundleShortVersionString": "1.0", "CFBundleVersion": "1",
            "CFBundlePackageType": "APPL", "MinimumOSVersion": "15.0"}))
        source = root / "main.c"
        source.write_text("int main(void) { return 0; }\n")
        sdk = build_ipa.command(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"]).strip()
        build_ipa.command(["xcrun", "clang", "-target", "arm64-apple-ios15.0", "-isysroot", sdk,
                           "-Wl,-headerpad_max_install_names", source, "-o", app / "Fixture"])
        source.write_text("int example_tweak(void) { return 42; }\n")
        library = root / "Example.dylib"
        build_ipa.command(["xcrun", "clang", "-target", "arm64-apple-ios15.0", "-isysroot", sdk,
                           "-dynamiclib", "-Wl,-install_name,@rpath/Example.dylib", source, "-o", library])
        make_deb(root / "Example.deb", {"Library/Example.dylib": library.read_bytes(),
                                      "Library/Example.bundle/resource.txt": b"smoke test resource"})
        fixture = root / "fixture.ipa"
        with zipfile.ZipFile(fixture, "w") as z:
            for p in app.rglob("*"):
                if p.is_file():
                    z.write(p, p.relative_to(root / "fixture").as_posix())
        report = {"inputs": [], "packages": [], "filters": []}
        env = {"IPA_URL": "https://fixture.invalid/input.ipa", "TWEAK_PATH": "Example.deb",
               "TWEAK_URL": "", "TWEAK_SHA256": "", "IPA_SHA256": "", "TARGET_IOS": "",
               "EXPECTED_APP_VERSION": "1.0", "REMOVE_EXTENSIONS": "false", "VALIDATION_MODE": "report", "USE_LATEST_CERCUBE": "false"}
        work = root / "work"
        work.mkdir()
        with patch.object(build_ipa, "ROOT", root), patch.dict(os.environ, env), patch.object(
                build_ipa, "download", side_effect=lambda url, dest: dest.write_bytes(fixture.read_bytes())):
            build_ipa.build(work, report)
        assert report["injected_load_commands"] == ["@rpath/Example.dylib"]
        assert report["verified_resource_files"] == 1
        assert report["status"].startswith("injection-verified")
        print(json.dumps({"result": "native packaging smoke test passed", "resources": report["verified_resource_files"]}))


if __name__ == "__main__":
    main()
