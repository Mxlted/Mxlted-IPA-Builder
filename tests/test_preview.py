import contextlib
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_validation import binary, make_deb
import build_ipa
from ipa_plan import input_checksums, inventory_report, sha256
from macho import ARM64_32


class PlanningTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.ipa = self.root / "Example App.ipa"
        self.package = self.root / "Tweak.deb"
        self.helper = self.root / "Helper.deb"
        self.make_ipa()
        make_deb(self.package, {"Library/Tweak.dylib": binary(),
                                "Library/Tweak.bundle/image": b"resource",
                                "Library/README": b"notes"})
        make_deb(self.helper, {"usr/lib/Helper.dylib": binary(minimum=0xE0000),
                               "usr/share/help.txt": b"notes"}, package="org.example.helper")

    def make_ipa(self, minimum="14.0", extra=None):
        info = {"CFBundleIdentifier": "org.example.app", "CFBundleExecutable": "Main"}
        if minimum is not None:
            info["MinimumOSVersion"] = minimum
        files = {"Main": binary(kind=2, minimum=0xE0000), "Info.plist": plistlib.dumps(info), **(extra or {})}
        with zipfile.ZipFile(self.ipa, "w") as archive:
            for name, data in files.items():
                archive.writestr("Payload/Example.app/" + name, data)

    def preview(self, *options, packages=None, as_json=True):
        script = Path(build_ipa.__file__).with_name("preview_ipa.py")
        command = [sys.executable, "-B", str(script), "--ipa", str(self.ipa)]
        for package in packages or (self.package, self.helper):
            command.extend(["--deb", str(package)])
        if as_json:
            command.append("--json")
        result = subprocess.run([*command, *options], cwd=self.root, capture_output=True, text=True)
        if as_json:
            return result.returncode, json.loads(result.stdout)
        return result

    def test_preview_reports_owners_skips_hashes_and_minimums_without_writing_outputs(self):
        originals = {p: sha256(p) for p in (self.ipa, self.package, self.helper)}
        code, report = self.preview("--ipa-sha256", originals[self.ipa].upper(), "--deb-sha256", "-",
                                    "--deb-sha256", originals[self.helper])
        self.assertEqual(code, 0, report)
        self.assertEqual(report["planned_load_commands"], ["@rpath/Tweak.dylib", "@rpath/Helper.dylib"])
        self.assertEqual(report["app_minimum_ios"], "14.0")
        primary, helper = report["packages"]
        self.assertEqual(primary["skipped_files"], ["Library/README"])
        self.assertEqual(helper["Package"], "org.example.helper")
        self.assertEqual(helper["skipped_files"], ["usr/share/help.txt"])
        self.assertEqual(helper["assets"], [{"source": "usr/lib/Helper.dylib", "destination": "Frameworks/Helper.dylib",
                                            "minimum_ios": ["14.0.0"]}])
        self.assertEqual(report["compatibility_warnings"].count(
            "Frameworks/Tweak.dylib: minimum iOS 15.0.0 exceeds the app minimum 14.0"), 1)
        self.assertTrue(report["inputs"][0]["checksum_matches"])
        self.assertNotIn("expected_sha256", report["inputs"][1])
        self.assertTrue(report["inputs"][2]["checksum_matches"])
        self.assertEqual({p: sha256(p) for p in originals}, originals)
        self.assertEqual(set(self.root.iterdir()), set(originals))
        result = self.preview(as_json=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        for detail in ("org.example.helper", "Frameworks/Tweak.dylib", "Skipped: Library/README", "15.0.0"):
            self.assertIn(detail, result.stdout)

    def test_deployment_versions_use_numeric_components_and_fall_back_to_main(self):
        for declared, expected, higher in [("15", "15", False), ("14.10", "14.10", True), (None, "14.0.0", True)]:
            with self.subTest(declared=declared):
                self.make_ipa(minimum=declared)
                code, report = self.preview()
                self.assertEqual(code, 0, report)
                self.assertEqual(report["app_minimum_ios"], expected)
                self.assertEqual(any("exceeds" in w for w in report["compatibility_warnings"]), higher)

    def test_broken_xml_filter_warns_and_companion_contents_are_excluded(self):
        nested = ["Applications/Other.app/Frameworks/Private.dylib",
                  "PlugIns/Other.appex/Library/Hidden.dylib",
                  "Library/Theme.bundle/Inner.app/Frameworks/Extra.dylib"]
        make_deb(self.package, {"Library/Tweak.dylib": binary(), "Library/Theme.bundle/icon": b"icon",
                                "Library/Tweak.plist": b'<?xml version="1.0"?><plist><dict></plist>',
                                **{p: binary() for p in nested}})
        code, report = self.preview(packages=[self.package])
        self.assertEqual(code, 0, report)
        self.assertEqual(report["planned_load_commands"], ["@rpath/Tweak.dylib"])
        self.assertEqual(report["packages"][0]["skipped_files"], sorted(nested))
        self.assertTrue(any("optional tweak filter" in w for w in report["compatibility_warnings"]))
        make_deb(self.package, {p: binary() for p in nested[:2]})
        code, report = self.preview(packages=[self.package])
        self.assertEqual(code, 1)
        self.assertIn("no injectable", report["error"])
        self.assertEqual(report["packages"][0]["skipped_files"], sorted(nested[:2]))

    def test_resource_helper_is_usable_with_a_tweak(self):
        make_deb(self.helper, {"Library/Theme.bundle/icon": b"icon"})
        code, report = self.preview()
        self.assertEqual(code, 0, report)
        self.assertEqual(report["packages"][1]["assets"][0]["destination"], "Theme.bundle")
        code, report = self.preview(packages=[self.helper])
        self.assertEqual(code, 1)
        self.assertIn("no injectable", report["error"])

    def test_case_insensitive_package_and_existing_app_conflicts(self):
        make_deb(self.helper, {"usr/lib/TWEAK.dylib": binary()}, package="org.example.helper")
        code, report = self.preview()
        self.assertEqual(code, 1)
        for detail in ("Duplicate payload", "org.example.tweak", "org.example.helper", "Frameworks/TWEAK.dylib"):
            self.assertIn(detail, report["error"])
        self.make_ipa(extra={"Frameworks/TWEAK.dylib": binary()})
        code, report = self.preview(packages=[self.package])
        self.assertEqual(code, 1)
        self.assertIn("already exists in IPA", report["error"])

    def test_preview_accounts_for_support_frameworks_cyan_may_copy(self):
        make_deb(self.package, {"Library/Tweak.dylib": binary(dependencies=("@rpath/Orion.framework/Orion",))})
        code, report = self.preview()
        self.assertEqual(code, 0, report)
        self.assertEqual(report["possible_cyan_frameworks"], {
            "Frameworks/Orion.framework": ["Frameworks/Tweak.dylib"],
            "Frameworks/CydiaSubstrate.framework": ["Frameworks/Tweak.dylib"]})
        make_deb(self.helper, {"Library/Orion.framework/Orion": binary(),
                               "Library/Orion.framework/Info.plist": plistlib.dumps({"CFBundleExecutable": "Orion"})},
                 package="org.example.helper")
        code, report = self.preview()
        self.assertEqual(code, 1)
        self.assertIn("org.example.helper", report["error"])
        self.assertIn("Cyan support framework", report["error"])
        self.make_ipa(extra={"Frameworks/CydiaSubstrate.framework/CydiaSubstrate": binary()})
        code, report = self.preview(packages=[self.package])
        self.assertEqual(code, 1)
        self.assertIn("from the base IPA", report["error"])

    def test_bad_checksums_are_rejected_before_unpacking(self):
        self.helper.write_bytes(b"changed download")
        code, report = self.preview("--deb-sha256", "-", "--deb-sha256", "0" * 64)
        self.assertEqual(code, 1)
        self.assertIn("DEB 2 SHA-256 mismatch", report["error"])
        self.assertEqual(report["packages"], [])
        self.assertFalse(report["inputs"][-1]["checksum_matches"])
        self.assertEqual(report["inputs"][-1]["sha256"], sha256(self.helper))
        for ipa, debs, message in [("abc", [], "IPA SHA-256"), ("", ["xyz"], "DEB SHA-256"),
                                   ("", ["-", "-", "-"], "More DEB checksums")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                input_checksums(ipa, debs, 2)

    def test_watch_devices_inherit_bundle_platform_and_still_reject_simulator(self):
        app = self.root / "Host.app"
        files = {
            "Watch/Companion.app/WatchMain": binary(cpu=ARM64_32, subtype=1, platform=4),
            "Watch/Companion.app/PlugIns/Child.appex/Child": binary(cpu=12, subtype=12, platform=4),
            "Watch/Companion.app/Frameworks/Sim.dylib": binary(platform=9),
            "PlugIns/Watch.appex/Info.plist": plistlib.dumps({"CFBundleSupportedPlatforms": ["WatchOS"]}),
            "PlugIns/Watch.appex/WatchExtension": binary(platform=4),
            "Frameworks/Phone.dylib": binary(platform=4),
        }
        for name, data in files.items():
            path = app / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        report = {}
        self.assertEqual(len(inventory_report(app, report)), 5)
        self.assertCountEqual(report["compatibility_warnings"], [
            "Frameworks/Phone.dylib: not an iOS device binary",
            "Watch/Companion.app/Frameworks/Sim.dylib: missing a watchOS device slice"])

    def test_dispatch_uses_public_fields_or_secret_fallbacks_and_preserves_extra_order(self):
        event = self.root / "event.json"
        env = {"IPA_BUILDER_EVENT_PATH": str(event), "IPA_URL": "https://private.invalid/a",
               "TWEAK_URL": "https://private.invalid/b", "EXTRA_DEB_URLS": "https://private.invalid/c\nhttps://private.invalid/d",
               "USE_LATEST_CERCUBE": "false"}
        with patch.dict(os.environ, env):
            event.write_text("{}")
            self.assertEqual(build_ipa.workflow_sources(), [f"https://private.invalid/{x}" for x in "abcd"])
            event.write_text(json.dumps({"inputs": {"ipa_url": "https://public.invalid/a",
                                                     "deb_url": "https://public.invalid/b",
                                                     "extra_deb_urls": "https://public.invalid/c https://public.invalid/d"}}))
            self.assertEqual(build_ipa.workflow_sources(), [f"https://public.invalid/{x}" for x in "abcd"])
            with patch.dict(os.environ, {"USE_LATEST_CERCUBE": "true"}):
                self.assertEqual(build_ipa.workflow_sources()[1:], [build_ipa.CERCUBE_LATEST_URL,
                                 "https://public.invalid/c", "https://public.invalid/d"])
        workflow = (build_ipa.ROOT / ".github/workflows/build-ipa.yml").read_text()
        for name in ("ipa_url", "deb_url", "extra_deb_urls"):
            self.assertNotIn("inputs." + name, workflow)
        for name in ("IPA_DOWNLOAD_URL", "DEB_DOWNLOAD_URL", "EXTRA_DEB_DOWNLOAD_URLS"):
            self.assertIn("secrets." + name, workflow)

    def test_build_stops_before_injecting_a_conflict_or_mismatched_input(self):
        env = {"IPA_URL": "https://fixture.invalid/base?sig=fixture-marker",
               "TWEAK_URL": "https://fixture.invalid/primary", "EXTRA_DEB_URLS": "https://fixture.invalid/extra",
               "IPA_SHA256": "", "DEB_SHA256": "", "USE_LATEST_CERCUBE": "false", "IPA_BUILDER_EVENT_PATH": "",
               "GITHUB_OUTPUT": "", "GITHUB_STEP_SUMMARY": "", "IPA_NAME": ""}
        sources = dict(zip((env["IPA_URL"], env["TWEAK_URL"], env["EXTRA_DEB_URLS"]),
                           (self.ipa, self.package, self.helper), strict=True))
        make_deb(self.helper, {"Library/Tweak.dylib": binary()}, package="org.example.helper")
        for pin, deb_pins, expected in [("1" * 64, "", "IPA SHA-256 mismatch"),
                                        ("", "- " + "2" * 64, "DEB 2 SHA-256 mismatch"),
                                        ("", "", "Duplicate payload")]:
            with self.subTest(expected=expected), patch.dict(os.environ, {**env, "IPA_SHA256": pin, "DEB_SHA256": deb_pins}), \
                    patch.object(build_ipa, "ROOT", self.root), patch.object(sys, "platform", "darwin"), \
                    patch.object(build_ipa, "download", side_effect=lambda url, dest: shutil.copyfile(sources[url], dest)), \
                    patch.object(build_ipa, "command") as native, patch.object(build_ipa, "entitlement_snapshot") as signing, \
                    contextlib.redirect_stdout(io.StringIO()) as stdout, contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(build_ipa.main(), 1)
                report = (self.root / "dist/build-report.json").read_text()
                self.assertIn(expected, json.loads(report)["error"])
                self.assertNotIn("fixture-marker", stdout.getvalue() + stderr.getvalue() + report)
                self.assertEqual([p.name for p in (self.root / "dist").iterdir()], ["build-report.json"])
                native.assert_not_called()
                signing.assert_not_called()
