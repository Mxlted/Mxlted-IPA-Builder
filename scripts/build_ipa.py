#!/usr/bin/env python3
"""Inject generic tweak payloads; report runtime compatibility separately."""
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

from ipa_plan import executable, input_checksums, input_label, inventory_report, prepare_plan, record_input, sha256, slice_ids
from macho import inspect_file

ROOT = Path(__file__).resolve().parents[1]
# Used by the "Use latest Cercube" checkbox. If the download endpoint moves,
# replace this URL here.
CERCUBE_LATEST_URL = "https://apt.cercube.com/download/rootful/latest"
MAX_DOWNLOAD = 2 * 1024**3


def output_name():
    name = os.getenv("IPA_NAME", "").strip() or "Injected-unsigned.ipa"
    if not re.fullmatch(r"[\w][\w .()-]{0,119}", name):
        raise ValueError("IPA name must start with a letter, number, or underscore and contain only letters, numbers, spaces, dots, underscores, hyphens, or parentheses (maximum 120 characters)")
    return name if name.lower().endswith(".ipa") else name + ".ipa"


def selected_tweak_source(public_url=""):
    use_cercube = os.getenv("USE_LATEST_CERCUBE", "false").lower()
    if use_cercube not in ("true", "false"):
        raise ValueError("USE_LATEST_CERCUBE must be true or false")
    if use_cercube == "true":
        return CERCUBE_LATEST_URL
    url = public_url.strip() or os.getenv("TWEAK_URL", "").strip()
    if url:
        return https_url(url)
    raise ValueError("Supply a primary DEB link, set the DEB_DOWNLOAD_URL secret, or select Use latest Cercube.")


def workflow_sources():
    # Read form links from the event file. A run step prints its explicit
    # environment before Python starts, so only pre-masked secrets go there.
    public = {}
    event_path = os.getenv("IPA_BUILDER_EVENT_PATH")
    if event_path:
        public = json.loads(Path(event_path).read_text(encoding="utf-8")).get("inputs") or {}
    ipa = (public.get("ipa_url") or "").strip() or os.getenv("IPA_URL", "").strip()
    if not ipa:
        raise ValueError("Supply an IPA link or set the IPA_DOWNLOAD_URL secret.")
    primary = selected_tweak_source(public.get("deb_url") or "")
    extras = (public.get("extra_deb_urls") or "").strip() or os.getenv("EXTRA_DEB_URLS", "")
    return [https_url(ipa), primary, *(https_url(url) for url in extras.split())]


def https_url(value):
    error = "Downloads require an HTTPS URL without embedded credentials or whitespace"
    try:
        u = urllib.parse.urlsplit(value)
        valid = u.scheme == "https" and u.hostname and u.username is None and u.password is None
        # urllib validates the port on access. Its exception can contain input text.
        _ = u.port
    except ValueError:
        raise ValueError(error) from None
    if not valid or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(error)
    return value


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class DownloadError(ValueError):
    """A public diagnostic that contains no source URL."""


def download(url, destination):
    https_url(url)
    opener = urllib.request.build_opener(HTTPSRedirect())
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "Mxlted-IPA-Builder/1.0"})
        with opener.open(request, timeout=90) as response, destination.open("wb") as output:
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise DownloadError("Download exceeds 2 GiB")
                output.write(chunk)
            length = response.headers.get("Content-Length")
            if not size or (length is not None and (not length.isdecimal() or size != int(length))):
                raise DownloadError("Download is empty or incomplete; check the direct download link")
    except DownloadError:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:
        # URLs may contain a signed token. Never include the underlying exception.
        status = f" HTTP {exc.code}." if isinstance(exc, urllib.error.HTTPError) else ""
        raise ValueError("Download failed." + status + " Check direct URL, expiry, and host access.") from None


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
    urls = workflow_sources()
    pins = input_checksums(os.getenv("IPA_SHA256", ""), os.getenv("DEB_SHA256", "").split(), len(urls) - 1)
    paths = []
    for index, (url, pin) in enumerate(zip(urls, pins, strict=True)):
        label = input_label(index)
        print(f"Downloading and verifying {label}...", flush=True)
        path = work / ("input.ipa" if index == 0 else f"input-{index}.deb")
        download(url, path)
        record_input(path, label, pin, report)
        paths.append(path)
    plan = prepare_plan(paths[0], paths[1:], work, report)
    app = plan.app
    original_entitlements = entitlement_snapshot(app)
    report["original_entitlement_keys"] = {p: sorted(e) for p, e in original_entitlements.items()}
    original_files = {p.relative_to(app).as_posix(): sha256(p)
                      for p in app.rglob("*") if p.is_file() and p != plan.main}

    print("Injecting libraries and resource bundles with pinned Cyan...", flush=True)
    result_dir = work / "output" / "Payload"
    result_dir.mkdir(parents=True)
    result_app = result_dir / app.name
    # Passing already validated assets bypasses Cyan's permissive deb extraction.
    # No fake-sign/TrollStore switch, identity spoof, version spoof, or min-OS lowering.
    command(["cyan", "-i", app, "-o", result_app, "-f", *plan.assets])
    after_entitlements = entitlement_snapshot(result_app)
    for bundle, entitlements in original_entitlements.items():
        if after_entitlements.get(bundle) != entitlements:
            raise ValueError(f"Original entitlements were lost/changed during injection: {bundle}")
    for relative, expected in plan.code_slices.items():
        if slice_ids(inspect_file(result_app / relative)) != expected:
            raise ValueError(f"Injector changed architecture slices: {relative}")
    verify_injection(result_app, plan.loads)
    verify_files(result_app, original_files)
    verify_files(result_app, plan.resource_hashes)
    report["injected_load_commands"] = plan.loads
    report["added_cyan_frameworks"] = [name for name in report["possible_cyan_frameworks"] if (result_app / name).is_dir()]
    report["verified_resource_files"] = len(plan.resource_hashes)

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
            raise ValueError("Building requires macOS. Use the GitHub workflow or run scripts/preview_ipa.py for a local preview.")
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
