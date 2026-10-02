#!/usr/bin/env python3
"""Inject generic tweak payloads; report runtime compatibility separately."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from archives import extract_deb, extract_ipa
from macho import (MAGICS, InvalidBinary, arm64, audit_dependencies, binaries, inspect_file,
                   version_tuple)

ROOT = Path(__file__).resolve().parents[1]
CYAN_COMMIT = "740d3716dcd98c20c000f12cdb88f1f0b2a533a4"
# Used by the "Use latest Cercube" checkbox. If the download endpoint moves,
# replace this URL and update the Cercube source link in README.md.
CERCUBE_LATEST_URL = "https://apt.cercube.com/download/rootful/latest"
MAX_DOWNLOAD = 2 * 1024**3


def selected_tweak_source():
    use_cercube = os.getenv("USE_LATEST_CERCUBE", "false").lower()
    if use_cercube not in ("true", "false"):
        raise ValueError("USE_LATEST_CERCUBE must be true or false")
    if use_cercube == "true":
        return CERCUBE_LATEST_URL
    url = os.getenv("TWEAK_URL", "").strip()
    if url:
        return https_url(url)
    path = os.getenv("TWEAK_PATH", "").strip()
    if path:
        return path
    raise ValueError("Enter a DEB download link or select Use latest Cercube.")


def compatibility_issue(report, message):
    report.setdefault("compatibility_warnings", []).append(message)
    if report.get("options", {}).get("validation_mode") == "strict":
        raise ValueError(message)


def check_compatibility(path, slices, report):
    try:
        arm64(slices, str(path))
    except InvalidBinary as exc:
        compatibility_issue(report, str(exc))


def sha256(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def https_url(value):
    u = urllib.parse.urlsplit(value)
    if u.scheme != "https" or not u.hostname or u.username or u.password or any(ord(c) < 32 for c in value):
        raise ValueError("Downloads require an HTTPS URL without embedded credentials")
    return value


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, destination):
    https_url(url)
    if os.getenv("GITHUB_ACTIONS"):
        print("::add-mask::" + url, flush=True)
    opener = urllib.request.build_opener(HTTPSRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "Mxlted-IPA-Builder/1.0"})
    try:
        with opener.open(request, timeout=90) as response, destination.open("wb") as output:
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise ValueError("Download exceeds 2 GiB")
                output.write(chunk)
    except (urllib.error.URLError, OSError) as exc:
        # URLs may contain a signed token. Never include the underlying exception.
        status = f" HTTP {exc.code}." if isinstance(exc, urllib.error.HTTPError) else ""
        raise ValueError("Download failed." + status + " Check direct URL, expiry, and host access.") from None


def repo_file(value):
    if not value or Path(value).is_absolute():
        raise ValueError("Use a repository-relative tweak path")
    path = (ROOT / value).resolve()
    if not path.is_relative_to(ROOT) or any(x in {".git", ".research", ".build", ".codex"} for x in path.relative_to(ROOT).parts):
        raise ValueError("Tweak path is outside permitted repository files")
    if not path.is_file():
        raise ValueError(f"Repository tweak file not found: {value}")
    return path


def acquire(source, expected_hash, destination, label, report):
    if source.startswith("https://"):
        download(source, destination)
        origin = "HTTPS download (URL omitted)"
    else:
        shutil.copyfile(repo_file(source), destination)
        origin = source
    digest = sha256(destination)
    report["inputs"].append({"label": label, "source": origin, "sha256": digest,
                             "bytes": destination.stat().st_size})
    if expected_hash and (not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash) or digest != expected_hash.lower()):
        raise ValueError(f"{label}: SHA-256 mismatch or invalid expected hash")
    return destination


def load_plist(path):
    with Path(path).open("rb") as f:
        data = plistlib.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"Expected dictionary plist: {Path(path).name}")
    return data


def executable(app):
    name = load_plist(app / "Info.plist").get("CFBundleExecutable", "")
    if not name or Path(name).name != name or "/" in name or "\\" in name:
        raise ValueError("Invalid CFBundleExecutable")
    result = app / name
    if not result.is_file():
        raise ValueError("CFBundleExecutable file is missing")
    return result


def package_assets(package, directory, app_info, main_name, report):
    if package.suffix == ".dylib":
        inspect_file(package)
        return [package]
    fields = extract_deb(package, directory)
    report["packages"].append(fields)
    data = directory / "data"
    # This pipeline is for app-local tweaks; it cannot install services or apps.
    paths = list(data.rglob("*"))
    if any(any(part in {"LaunchDaemons", "LaunchAgents", "PreferenceBundles", "Applications"} for part in p.parts) for p in paths):
        compatibility_issue(report, "Package includes jailbreak services, preferences, or apps; those are not installed as system components")
    assets = []
    for p in sorted(paths):
        if any(parent.suffix in (".bundle", ".framework") for parent in p.relative_to(data).parents):
            continue
        if p.suffix in (".bundle", ".framework") and p.is_dir():
            assets.append(p)
        elif p.suffix == ".dylib" and p.is_file():
            assets.append(p)
            flt = p.with_suffix(".plist")
            if flt.is_file():
                filters = load_plist(flt).get("Filter", {})
                bundles, executables = filters.get("Bundles", []), filters.get("Executables", [])
                if (bundles or executables) and app_info.get("CFBundleIdentifier") not in bundles and main_name not in executables:
                    compatibility_issue(report, f"{p.name}: tweak filter does not match this app's bundle ID/executable; injecting as requested")
                report["filters"].append({"dylib": p.name, "filter": filters})
    if not any(p.suffix in (".dylib", ".framework") for p in assets):
        raise ValueError("Deb contains no injectable dylib/framework")
    covered = {p for a in assets for p in ([a] if a.is_file() else a.rglob("*")) if p.is_file()}
    filters = {p.with_suffix(".plist") for p in assets if p.suffix == ".dylib"}
    unused = [str(p.relative_to(data)) for p in paths if p.is_file() and p not in covered | filters]
    if unused:
        compatibility_issue(report, "Extra deb payload requires app-specific placement; preserved under DebResources, without executing package scripts")
        report.setdefault("extra_payloads", []).append({"root": str(data), "files": unused})
    return assets


def command(args):
    result = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        raise ValueError(f"{Path(str(args[0])).name} failed: {result.stdout[-4000:]}")
    return result.stdout


def inspect_tree(root, report):
    for path, slices in binaries(root):
        if "DebResources" in path.relative_to(root).parts:
            continue
        check_compatibility(path.relative_to(root), slices, report)


def entitlement_snapshot(app):
    result = {}
    for bundle in [app, *app.rglob("*.appex")]:
        process = subprocess.run(["codesign", "--no-strict", "-d", "--entitlements", "-", "--xml", str(bundle)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if process.returncode == 0 and process.stdout.strip():
            result[str(bundle.relative_to(app))] = plistlib.loads(process.stdout)
    return result


def inventory_report(app, target_ios, report):
    inventory = [(p, s) for p, s in binaries(app) if "DebResources" not in p.relative_to(app).parts]
    rows = []
    for path, slices in inventory:
        label = str(path.relative_to(app))
        check_compatibility(label, slices, report)
        for info in slices:
            if info["kind"] not in (2, 6, 8):
                compatibility_issue(report, f"{label}: Mach-O is not an executable, dylib, or loadable bundle")
            if target_ios and info["minimum_os"] and version_tuple(info["minimum_os"]) > version_tuple(target_ios):
                compatibility_issue(report, f"{label}: requires iOS {info['minimum_os']}, newer than target {target_ios}")
        rows.append({"file": label, "slices": slices})
    try:
        audit_dependencies(app, executable(app), inventory)
        report["dependency_audit"] = "passed for arm64 static dependencies"
    except InvalidBinary as exc:
        report["dependency_audit"] = "incomplete; first finding recorded in compatibility_warnings"
        compatibility_issue(report, str(exc))
    return rows


def verify_injection(app, expected_loads):
    """Injection success is structural, regardless of compatibility findings."""
    for info in inspect_file(executable(app)):
        if expected_loads and not any(rp in ("@executable_path/Frameworks", "@loader_path/Frameworks") for rp in info["rpaths"]):
            raise ValueError("Injector did not provide a Frameworks runpath in every main slice")
        missing = set(expected_loads) - {d["path"] for d in info["dependencies"]}
        if missing:
            raise ValueError("Injector did not add expected load commands in every main slice: " + ", ".join(sorted(missing)))
    for load in expected_loads:
        destination = app / "Frameworks" / load.removeprefix("@rpath/")
        if not destination.is_file() or any(s["kind"] != 6 for s in inspect_file(destination)):
            raise ValueError(f"Missing/invalid injected library: {load}")


def build(work, report):
    ipa_source = os.getenv("IPA_URL", "").strip()
    if not ipa_source:
        raise ValueError("Enter an IPA download link.")
    https_url(ipa_source)
    tweak_source = selected_tweak_source()
    tweak_hash = os.getenv("TWEAK_SHA256", "").strip()
    target_ios = os.getenv("TARGET_IOS", "").strip()
    if target_ios:
        version_tuple(target_ios)
    remove = os.getenv("REMOVE_EXTENSIONS", "false").lower()
    if remove not in ("true", "false"):
        raise ValueError("REMOVE_EXTENSIONS must be true or false")
    mode = os.getenv("VALIDATION_MODE", "report").lower()
    if mode not in ("report", "strict"):
        raise ValueError("VALIDATION_MODE must be report or strict")
    report["options"] = {"remove_extensions": remove == "true", "target_ios": target_ios or None, "validation_mode": mode}
    print("Downloading IPA and checking its bundle...", flush=True)
    ipa = acquire(ipa_source, os.getenv("IPA_SHA256", "").strip(), work / "input.ipa", "IPA", report)
    app = extract_ipa(ipa, work / "input")
    info = load_plist(app / "Info.plist")
    main = executable(app)
    report["app"] = {k: info.get(k) for k in ("CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleVersion", "MinimumOSVersion")}
    expected = os.getenv("EXPECTED_APP_VERSION", "").strip()
    if expected and info.get("CFBundleShortVersionString") != expected:
        raise ValueError("IPA app version differs from expected_app_version")
    # Remove optional executables BEFORE checking encryption. Extensions may have
    # remained encrypted even when the main executable was decrypted correctly.
    remove_names = []
    if remove == "true":
        remove_names = ["PlugIns", "Extensions", "Watch", "WatchKit", "com.apple.WatchPlaceholder", "AppClips"]
    report["removed"] = []
    for name in remove_names:
        path = app / name
        if path.exists():
            report["removed"].append(name)
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
    main_slices = inspect_file(main)
    if any(s["kind"] != 2 for s in main_slices):
        raise ValueError("Main app binary must be MH_EXECUTE")
    if any(s["encrypted"] for s in main_slices):
        raise ValueError("Main executable is encrypted; supply a decrypted IPA")
    original_entitlements = entitlement_snapshot(app)
    report["original_entitlement_keys"] = {p: sorted(e) for p, e in original_entitlements.items()}
    inspect_tree(app, report)
    if info.get("MinimumOSVersion") and target_ios and version_tuple(info["MinimumOSVersion"]) > version_tuple(target_ios):
        compatibility_issue(report, "App MinimumOSVersion is newer than target_ios")

    config = json.loads((ROOT / "builder.json").read_text())
    extras = config.get("extra_tweaks", [])
    if not isinstance(extras, list) or len(extras) > 20:
        raise ValueError("extra_tweaks must be an array of at most 20 objects")
    primary_kind = "dylib" if urllib.parse.urlsplit(tweak_source).path.endswith(".dylib") else "deb"
    sources = [{"source": tweak_source, "sha256": tweak_hash, "kind": primary_kind}] + extras
    all_assets, names, resource_hashes, injected = [], set(), {}, []
    for index, item in enumerate(sources):
        kind = item.get("kind", "deb")
        if kind not in ("deb", "dylib"):
            raise ValueError("Tweak kind must be deb or dylib")
        source = item["source"]
        folder = work / f"tweak-{index}"
        folder.mkdir()
        # Preserve standalone dylib names because other libraries may link to them.
        name = Path(urllib.parse.urlsplit(source).path).name if kind == "dylib" else "package.deb"
        if kind == "dylib" and not name.endswith(".dylib"):
            raise ValueError("Standalone dylib URL/path must end in .dylib")
        package = acquire(source, item.get("sha256", ""), folder / name, f"tweak-{index}", report)
        assets = package_assets(package, folder / "unpacked", info, main.name, report)
        for asset in assets:
            key = asset.name.casefold()
            if key in names:
                raise ValueError(f"Duplicate tweak/resource name: {asset.name}")
            names.add(key)
            if asset.suffix == ".framework":
                if executable(asset).name != asset.stem:
                    raise ValueError("Framework executable name must match framework name for Cyan")
            destination = (Path("Frameworks") / asset.name if asset.suffix in (".dylib", ".framework") else Path(asset.name))
            parent = app / destination.parent
            if parent.exists() and any(p.name.casefold() == key for p in parent.iterdir()):
                raise ValueError(f"{asset.name} already exists in IPA; use a clean base IPA")
            if asset.suffix in (".dylib", ".framework"):
                leaf = asset.name if asset.suffix == ".dylib" else asset.name + "/" + asset.stem
                injected.append("@rpath/" + leaf)
            for file in ([asset] if asset.is_file() else asset.rglob("*")):
                if not file.is_file():
                    continue
                with file.open("rb") as f:
                    is_code = f.read(4) in MAGICS
                if is_code:
                    binary_slices = inspect_file(file)
                    check_compatibility(file.name, binary_slices, report)
                    if (asset.suffix == ".dylib" or (asset.suffix == ".framework" and file == executable(asset))) and any(s["kind"] != 6 for s in binary_slices):
                        raise ValueError(f"{file.name}: injected library must be MH_DYLIB")
                    if asset.suffix == ".bundle":
                        compatibility_issue(report, "Executable .bundle included; verify your signer signs this nested bundle")
                else:
                    rel = destination / file.relative_to(asset) if asset.is_dir() else destination
                    resource_hashes[str(rel)] = sha256(file)
            all_assets.append(asset)

    print("Injecting libraries and resource bundles with pinned Cyan...", flush=True)
    result_dir = work / "output" / "Payload"
    result_dir.mkdir(parents=True)
    result_app = result_dir / app.name
    # Passing already validated assets bypasses Cyan's permissive deb extraction.
    # No fake-sign/TrollStore switch, identity spoof, version spoof, or min-OS lowering.
    command(["cyan", "-i", app, "-o", result_app, "-f", *all_assets])
    after_entitlements = entitlement_snapshot(result_app)
    for bundle, entitlements in original_entitlements.items():
        if after_entitlements.get(bundle) != entitlements:
            raise ValueError(f"Original entitlements were lost/changed during injection: {bundle}")
    result_slices = inspect_file(executable(result_app))
    if {(s["cpu"], s["subtype"]) for s in result_slices} != {(s["cpu"], s["subtype"]) for s in main_slices}:
        raise ValueError("Injector unexpectedly changed the main executable's architecture slices")
    verify_injection(result_app, injected)
    for relative, digest in resource_hashes.items():
        file = result_app / relative
        if not file.is_file() or sha256(file) != digest:
            raise ValueError(f"Missing/changed injected resource: {relative}")

    # Report the combined minimum without changing the app's install metadata.
    required = [info.get("MinimumOSVersion", "0.0")]
    required += [s["minimum_os"] for _, sl in binaries(result_app) for s in sl if s["minimum_os"]]
    for p in result_app.rglob("Info.plist"):
        value = load_plist(p).get("MinimumOSVersion")
        if value:
            required.append(value)
    for package in report["packages"]:
        required += re.findall(r"firmware\s*\(>=\s*([0-9.]+)\)", package.get("Depends", ""))
    minimum = max(required, key=version_tuple)
    if target_ios and version_tuple(minimum) > version_tuple(target_ios):
        compatibility_issue(report, f"Combined app requires iOS {minimum}, newer than target {target_ios}")
    output_info = load_plist(result_app / "Info.plist")
    for key in ("CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleVersion", "MinimumOSVersion"):
        if output_info.get(key) != info.get(key):
            raise ValueError(f"Unexpected app identity/version change: {key}")
    report["combined_minimum_ios"] = minimum
    report["injected_load_commands"] = injected
    report["verified_resource_files"] = len(resource_hashes)

    # Preserve existing entitlement blobs for SignTools to inspect/reconcile.
    # Existing signatures become invalid after patching; SignTools must re-sign
    # every image. Embedded profiles are intentionally not carried forward.
    for path in list(result_app.rglob("embedded.mobileprovision")) + list(result_app.rglob("cyan.entitlements")):
        path.unlink()
    for path in sorted(result_app.rglob("_CodeSignature"), reverse=True):
        if path.is_dir():
            shutil.rmtree(path)
    print("Checking all retained binaries, library paths, and injected resources...", flush=True)
    report["binaries"] = inventory_report(result_app, target_ios, report)
    # Preserve payload that has no generic injection destination as data, not as
    # extra executable components. A later app-specific adapter can use it.
    for index, payload in enumerate(report.get("extra_payloads", [])):
        root = Path(payload.pop("root"))
        relative = f"DebResources/package-{index}.zip"
        dest = result_app / relative
        if dest.exists():
            raise ValueError("Extra deb payload destination already exists in app")
        dest.parent.mkdir(exist_ok=True)
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
            for name in payload["files"]:
                z.write(root / name, name)
        payload["preserved_at"] = relative
    output = ROOT / "dist" / "Injected-unsigned.ipa"
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for file in sorted(result_app.rglob("*")):
            if file.is_file():
                z.write(file, file.relative_to(result_dir.parent).as_posix())
    with zipfile.ZipFile(output) as z:
        if z.testzip() is not None:
            raise ValueError("Final IPA ZIP integrity check failed")
    digest = sha256(output)
    (ROOT / "dist" / "SHA256SUMS.txt").write_text(f"{digest}  {output.name}\n")
    report["output"] = {"name": output.name, "sha256": digest, "bytes": output.stat().st_size}
    report["status"] = "injection-verified; signing-and-device-test-required"
    report["compatibility_warnings"] = list(dict.fromkeys(report.get("compatibility_warnings", [])))


def save_report(report):
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    (dist / "build-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    # Keep markdown free of untrusted input values; full details are in JSON.
    lines = ["# IPA build report", "", "Status: " + report["status"], "",
             "Cyan commit: `" + CYAN_COMMIT + "`", "",
             "Compatibility warnings: " + str(len(report.get("compatibility_warnings", []))), "",
             "See build-report.json for app/package versions, hashes, library inventory, and any error.", "",
             "This is a pre-signing build. Upload Injected-unsigned.ipa to SignTools and sign all nested code.",
             "Static checks do not prove launch, hooks, authentication, or runtime resource lookup."]
    text = "\n".join(lines) + "\n"
    (dist / "build-report.md").write_text(text, encoding="utf-8")
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text)


def main():
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    # Avoid mistaking a previous local run's IPA for a failed run's output.
    for name in ("Injected-unsigned.ipa", "SHA256SUMS.txt"):
        (dist / name).unlink(missing_ok=True)
    report = {"status": "failed", "cyan_commit": CYAN_COMMIT, "inputs": [],
              "packages": [], "filters": [], "limitations": [
                  "No device launch/signing test is performed by this job.",
                  "System dyld cache symbols, runtime dlopen, hooks and sandbox paths are not proven.",
                  "Jailbreak-only code and app-version incompatibilities require tweak-specific fixes."]}
    try:
        if sys.platform != "darwin":
            raise ValueError("Building requires macOS; run the GitHub workflow. Unit tests also run on Windows/Linux.")
        with tempfile.TemporaryDirectory(prefix="ipa-builder-") as folder:
            build(Path(folder), report)
    except Exception as exc:
        report["error"] = str(exc)
        (dist / "Injected-unsigned.ipa").unlink(missing_ok=True)
        (dist / "SHA256SUMS.txt").unlink(missing_ok=True)
        print("Build failed: " + str(exc), file=sys.stderr)
        return 1
    finally:
        save_report(report)
    print("Injection verified. Review compatibility warnings, then sign and test with SignTools.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
