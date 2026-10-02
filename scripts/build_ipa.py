#!/usr/bin/env python3
"""Inject generic tweak payloads; report runtime compatibility separately."""
import hashlib
import http.client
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
from macho import MAGICS, InvalidBinary, arm64, binaries, inspect_file

ROOT = Path(__file__).resolve().parents[1]
# Used by the "Use latest Cercube" checkbox. If the download endpoint moves,
# replace this URL and update the Cercube source link in README.md.
CERCUBE_LATEST_URL = "https://apt.cercube.com/download/rootful/latest"
MAX_DOWNLOAD = 2 * 1024**3


def output_name():
    name = os.getenv("IPA_NAME", "").strip() or "Injected-unsigned.ipa"
    if not re.fullmatch(r"[\w][\w .()-]{0,119}", name):
        raise ValueError("IPA name must start with a letter, number, or underscore and contain only letters, numbers, spaces, dots, underscores, hyphens, or parentheses (maximum 120 characters)")
    return name if name.lower().endswith(".ipa") else name + ".ipa"


def selected_tweak_source():
    use_cercube = os.getenv("USE_LATEST_CERCUBE", "false").lower()
    if use_cercube not in ("true", "false"):
        raise ValueError("USE_LATEST_CERCUBE must be true or false")
    if use_cercube == "true":
        return CERCUBE_LATEST_URL
    url = os.getenv("TWEAK_URL", "").strip()
    if url:
        return https_url(url)
    raise ValueError("Enter a DEB download link or select Use latest Cercube.")


def compatibility_issue(report, message):
    report.setdefault("compatibility_warnings", []).append(message)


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
            length = response.headers.get("Content-Length")
            if not size or (length is not None and size != int(length)):
                raise ValueError("Download is empty or incomplete; check the direct download link")
    except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        # URLs may contain a signed token. Never include the underlying exception.
        status = f" HTTP {exc.code}." if isinstance(exc, urllib.error.HTTPError) else ""
        raise ValueError("Download failed." + status + " Check direct URL, expiry, and host access.") from None


def acquire(url, destination, label, report):
    download(url, destination)
    report["inputs"].append({"label": label, "sha256": sha256(destination),
                             "bytes": destination.stat().st_size})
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
                try:
                    filters = load_plist(flt).get("Filter", {})
                    bundles, executables = filters.get("Bundles", []), filters.get("Executables", [])
                    if not isinstance(bundles, list) or not isinstance(executables, list):
                        raise ValueError("Invalid filter lists")
                    if (bundles or executables) and app_info.get("CFBundleIdentifier") not in bundles and main_name not in executables:
                        compatibility_issue(report, f"{p.name}: tweak filter does not match this app's bundle ID/executable; injecting as requested")
                except (ValueError, TypeError, AttributeError, plistlib.InvalidFileException):
                    compatibility_issue(report, f"{p.name}: could not interpret the optional tweak filter; injecting as requested")
    if not any(p.suffix in (".dylib", ".framework") for p in assets):
        raise ValueError("Deb contains no injectable dylib/framework")
    covered = {p for a in assets for p in ([a] if a.is_file() else a.rglob("*")) if p.is_file()}
    filters = {p.with_suffix(".plist") for p in assets if p.suffix == ".dylib"}
    unused = sorted(p.relative_to(data).as_posix() for p in paths if p.is_file() and p not in covered | filters)
    if unused:
        compatibility_issue(report, "Unsupported DEB files were skipped; only dylibs, frameworks, and .bundle resources have a generic injection destination")
        report["skipped_files"] = unused
    return assets


def command(args):
    result = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        raise ValueError(f"{Path(str(args[0])).name} failed: {result.stdout[-4000:]}")
    return result.stdout


def entitlement_snapshot(app):
    result = {}
    for bundle in [app, *app.rglob("*.appex")]:
        process = subprocess.run(["codesign", "--no-strict", "-d", "--entitlements", "-", "--xml", str(bundle)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if process.returncode == 0 and process.stdout.strip():
            result[str(bundle.relative_to(app))] = plistlib.loads(process.stdout)
    return result


def inventory_report(app, report):
    rows = []
    for path, slices in binaries(app):
        label = path.relative_to(app).as_posix()
        check_compatibility(label, slices, report)
        rows.append({"file": label, "slices": slices})
    return rows


def architecture_slices(path):
    return sorted((s["cpu"], s["subtype"]) for s in inspect_file(path))


def verify_files(app, hashes):
    for relative, digest in hashes.items():
        file = app / relative
        if not file.is_file() or sha256(file) != digest:
            raise ValueError(f"Missing/changed app or resource file: {relative}")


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
    print("Downloading IPA and checking its bundle...", flush=True)
    ipa = acquire(ipa_source, work / "input.ipa", "IPA", report)
    app = extract_ipa(ipa, work / "input")
    info = load_plist(app / "Info.plist")
    main = executable(app)
    report["app"] = {k: info.get(k) for k in ("CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleVersion", "MinimumOSVersion")}
    main_slices = inspect_file(main)
    if any(s["kind"] != 2 for s in main_slices):
        raise ValueError("Main app binary must be MH_EXECUTE")
    if any(s["encrypted"] for s in main_slices):
        raise ValueError("Main executable is encrypted; supply a decrypted IPA")
    original_entitlements = entitlement_snapshot(app)
    report["original_entitlement_keys"] = {p: sorted(e) for p, e in original_entitlements.items()}
    # Cyan may move the input app. Snapshot before invoking it, including
    # extensions and identity metadata; only the main executable may change.
    original_files = {p.relative_to(app).as_posix(): sha256(p)
                      for p in app.rglob("*") if p.is_file() and p != main}
    package = acquire(tweak_source, work / "package.deb", "DEB", report)
    assets = package_assets(package, work / "unpacked", info, main.name, report)
    names, resource_hashes, injected, code_slices = set(), {}, [], {}
    for asset in assets:
        key = asset.name.casefold()
        if key in names:
            raise ValueError(f"Duplicate tweak/resource name: {asset.name}")
        names.add(key)
        library = asset.suffix in (".dylib", ".framework")
        destination = Path("Frameworks") / asset.name if library else Path(asset.name)
        parent = app / destination.parent
        if parent.exists() and any(p.name.casefold() == key for p in parent.iterdir()):
            raise ValueError(f"{asset.name} already exists in IPA; use a clean base IPA")
        if library:
            binary = executable(asset) if asset.is_dir() else asset
            if asset.is_dir() and binary.name != asset.stem:
                raise ValueError("Framework executable name must match framework name for Cyan")
            if any(s["kind"] != 6 for s in inspect_file(binary)):
                raise ValueError(f"{binary.name}: injected library must be MH_DYLIB")
            leaf = asset.name if asset.is_file() else asset.name + "/" + binary.name
            injected.append("@rpath/" + leaf)
        for file in ([asset] if asset.is_file() else asset.rglob("*")):
            if not file.is_file():
                continue
            relative = destination / file.relative_to(asset) if asset.is_dir() else destination
            with file.open("rb") as f:
                is_code = f.read(4) in MAGICS
            if is_code:
                code_slices[relative.as_posix()] = architecture_slices(file)
                if asset.suffix == ".bundle":
                    compatibility_issue(report, "Executable .bundle included; verify your signer signs this nested bundle")
            else:
                resource_hashes[relative.as_posix()] = sha256(file)

    print("Injecting libraries and resource bundles with pinned Cyan...", flush=True)
    result_dir = work / "output" / "Payload"
    result_dir.mkdir(parents=True)
    result_app = result_dir / app.name
    # Passing already validated assets bypasses Cyan's permissive deb extraction.
    # No fake-sign/TrollStore switch, identity spoof, version spoof, or min-OS lowering.
    command(["cyan", "-i", app, "-o", result_app, "-f", *assets])
    after_entitlements = entitlement_snapshot(result_app)
    for bundle, entitlements in original_entitlements.items():
        if after_entitlements.get(bundle) != entitlements:
            raise ValueError(f"Original entitlements were lost/changed during injection: {bundle}")
    code_slices[main.name] = sorted((s["cpu"], s["subtype"]) for s in main_slices)
    for relative, expected in code_slices.items():
        if architecture_slices(result_app / relative) != expected:
            raise ValueError(f"Injector changed architecture slices: {relative}")
    verify_injection(result_app, injected)
    verify_files(result_app, original_files)
    verify_files(result_app, resource_hashes)
    report["injected_load_commands"] = injected
    report["verified_resource_files"] = len(resource_hashes)

    # Preserve existing entitlement blobs for the signing tool to inspect/reconcile.
    # Existing signatures become invalid after patching; the signing tool must re-sign
    # every image. Embedded profiles are intentionally not carried forward.
    for path in list(result_app.rglob("embedded.mobileprovision")) + list(result_app.rglob("cyan.entitlements")):
        path.unlink()
    for path in sorted(result_app.rglob("_CodeSignature"), reverse=True):
        if path.is_dir():
            shutil.rmtree(path)
    print("Checking retained binaries and packaging the IPA...", flush=True)
    report["binaries"] = inventory_report(result_app, report)
    output = ROOT / "dist" / output_name()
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
             "Compatibility warnings: " + str(len(report.get("compatibility_warnings", []))), "",
             "See build-report.json for app/package versions, hashes, library inventory, and any error.", "",
             "This is a pre-signing build. Use your preferred signing tool to sign the IPA and all nested code.",
             "Static checks do not prove launch, hooks, authentication, or runtime resource lookup."]
    text = "\n".join(lines) + "\n"
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text)


def main():
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    output = None
    (dist / "SHA256SUMS.txt").unlink(missing_ok=True)
    report = {"status": "failed", "inputs": [],
              "packages": [], "limitations": [
                  "No device launch/signing test is performed by this job.",
                  "Dependencies, OS compatibility, runtime hooks and resource lookup are not proven.",
                  "Jailbreak-only code and app-version incompatibilities require tweak-specific fixes."]}
    try:
        output = dist / output_name()
        # Avoid mistaking a previous local run's IPA for a failed run's output.
        output.unlink(missing_ok=True)
        if sys.platform != "darwin":
            raise ValueError("Building requires macOS; run the GitHub workflow. Unit tests also run on Windows/Linux.")
        with tempfile.TemporaryDirectory(prefix="ipa-builder-") as folder:
            build(Path(folder), report)
        if os.getenv("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
                f.write(f"ipa_path=dist/{output.name}\n")
    except Exception as exc:
        report["status"] = "failed"
        report["error"] = str(exc)
        if output is not None:
            output.unlink(missing_ok=True)
        (dist / "SHA256SUMS.txt").unlink(missing_ok=True)
        print("Build failed: " + str(exc), file=sys.stderr)
        return 1
    finally:
        save_report(report)
    print("Injection verified. Review compatibility warnings, then sign and test the IPA.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
