"""Shared input verification and static planning for the preview and native build."""
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import plistlib
import re
import unicodedata
from xml.parsers.expat import ExpatError

from archives import extract_deb, extract_ipa
from macho import ARM64, IOS, WATCHOS, MAGICS, InvalidBinary, arm64, binaries, check_watch_device, inspect_file


# Keep aligned with Executable.common in the pinned Cyan and its Orion dependency.
# Only standalone dylibs trigger Cyan's bundled framework copies.
CYAN_SUPPORT = {
    "substrate.": "CydiaSubstrate.framework",
    "orion.": "Orion.framework",
    "cephei.": "Cephei.framework",
    "cepheiui.": "CepheiUI.framework",
    "cepheiprefs.": "CepheiPrefs.framework",
}


def cyan_frameworks(slices):
    needed = set()
    for image in slices:
        for dependency in image["dependencies"]:
            path = dependency["path"]
            if path.startswith(("/Library/", "/usr/lib/", "@")):
                name = path.split()[0].lower()
                needed.update(framework for token, framework in CYAN_SUPPORT.items() if token in name)
    if "Orion.framework" in needed:
        needed.add("CydiaSubstrate.framework")
    return sorted(needed)


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def input_label(index):
    if index == 0:
        return "IPA"
    return "DEB" if index == 1 else f"DEB {index}"


def input_checksums(ipa_hash, deb_hashes, package_count):
    if len(deb_hashes) > package_count:
        raise ValueError("More DEB checksums than DEB inputs")
    pins = []
    for index, value in enumerate([ipa_hash, *deb_hashes]):
        value = value.strip().lower()
        if value in ("", "-"):
            pins.append(None)
        elif re.fullmatch(r"[0-9a-f]{64}", value):
            pins.append(value)
        else:
            raise ValueError(f"{input_label(index)} SHA-256 must be 64 hexadecimal digits")
    return pins + [None] * (package_count + 1 - len(pins))


def record_input(path, label, expected, report):
    actual = sha256(path)
    entry = {"label": label, "sha256": actual, "bytes": path.stat().st_size}
    report["inputs"].append(entry)
    if expected:
        entry["expected_sha256"] = expected
        entry["checksum_matches"] = actual == expected
        if actual != expected:
            raise ValueError(f"{label} SHA-256 mismatch: expected {expected}, got {actual}")


def load_plist(path):
    with path.open("rb") as stream:
        data = plistlib.load(stream)
    if not isinstance(data, dict):
        raise ValueError(f"Expected dictionary plist: {path.name}")
    return data


def executable(app):
    name = load_plist(app / "Info.plist").get("CFBundleExecutable")
    if not isinstance(name, str) or not name or Path(name).name != name or "/" in name or "\\" in name:
        raise ValueError("Invalid CFBundleExecutable")
    result = app / name
    if not result.is_file():
        raise ValueError("CFBundleExecutable file is missing")
    return result


def compatibility_issue(report, message):
    report.setdefault("compatibility_warnings", []).append(message)


def check_compatibility(label, slices, report, platform=IOS):
    try:
        if platform == WATCHOS:
            check_watch_device(slices, label)
        else:
            arm64(slices, label)
    except InvalidBinary as exc:
        compatibility_issue(report, str(exc))


def bundle_platforms(app):
    platforms = {app: IOS}
    for watch in (app / "Watch").glob("*.app"):
        platforms[watch] = WATCHOS
    for plist in app.rglob("Info.plist"):
        bundle = plist.parent
        if bundle == app or bundle.suffix not in (".app", ".appex"):
            continue
        try:
            info = load_plist(plist)
        except (ValueError, ExpatError, plistlib.InvalidFileException):
            continue
        supported = info.get("CFBundleSupportedPlatforms", [])
        names = supported.copy() if isinstance(supported, list) else []
        names.append(info.get("DTPlatformName"))
        names = {s.lower() for s in names if isinstance(s, str)}
        if names & {"watchos", "watchsimulator"}:
            platforms[bundle] = WATCHOS
        elif names & {"iphoneos", "iphonesimulator"}:
            platforms.setdefault(bundle, IOS)
    return platforms


def inventory_report(app, report):
    rows = []
    platforms = bundle_platforms(app)
    for path, slices in binaries(app):
        label = path.relative_to(app).as_posix()
        platform = next(platforms[parent] for parent in path.parents if parent in platforms)
        check_compatibility(label, slices, report, platform)
        rows.append({"file": label, "slices": slices})
    return rows


def check_filter(path, app_info, main_name, report):
    try:
        selectors = load_plist(path).get("Filter", {})
        bundles = selectors.get("Bundles", [])
        executables = selectors.get("Executables", [])
        if not isinstance(bundles, list) or not isinstance(executables, list):
            raise ValueError("Invalid filter lists")
        if (bundles or executables) and app_info.get("CFBundleIdentifier") not in bundles and main_name not in executables:
            compatibility_issue(report, f"{path.stem}.dylib: tweak filter does not match this app's bundle ID/executable")
    except (ValueError, TypeError, AttributeError, ExpatError, plistlib.InvalidFileException):
        compatibility_issue(report, f"{path.stem}.dylib: could not interpret the optional tweak filter")


def package_assets(package, directory, app_info, main_name, report):
    fields, skipped_apps = extract_deb(package, directory)
    label = input_label(len(report["packages"]) + 1)
    entry = {**fields, "input": label, "assets": [], "skipped_files": []}
    report["packages"].append(entry)
    data = directory / "data"
    paths = sorted(data.rglob("*"))
    if skipped_apps:
        compatibility_issue(report, f"{label}: skipped files belonging to companion apps or app extensions")
    system_dirs = {"LaunchDaemons", "LaunchAgents", "PreferenceBundles", "Applications"}
    if any(system_dirs.intersection(p.relative_to(data).parts) for p in paths):
        compatibility_issue(report, f"{label}: package includes services, preferences, or apps intended for system installation")
    assets, covered = [], set()
    for path in paths:
        if any(parent.suffix in (".bundle", ".framework") for parent in path.relative_to(data).parents):
            continue
        if path.suffix in (".bundle", ".framework") and path.is_dir():
            assets.append(path)
            covered.update(path.rglob("*"))
        elif path.suffix == ".dylib" and path.is_file():
            assets.append(path)
            covered.add(path)
            selector = path.with_suffix(".plist")
            if selector.is_file():
                covered.add(selector)
                check_filter(selector, app_info, main_name, report)
    unused = [p.relative_to(data).as_posix() for p in paths if p.is_file() and p not in covered]
    if unused:
        compatibility_issue(report, f"{label}: Unsupported DEB files were skipped")
    entry["skipped_files"] = sorted(skipped_apps + unused)
    if entry["skipped_files"]:
        report.setdefault("skipped_files", []).extend(entry["skipped_files"])
    if not assets:
        raise ValueError(f"{label} contains no injectable dylib/framework or standalone resource bundle")
    return assets


def version_tuple(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}(?:\.[0-9]{1,5}){0,2}", value):
        parts = [int(n) for n in value.split(".")]
        return tuple(parts + [0] * (3 - len(parts)))
    return None


def ios_minimums(slices):
    versions = {s["minimum_os"] for s in slices if s["minimum_os"] and
                (s["platform"] == IOS or (s["platform"] is None and s["cpu"] == ARM64))}
    return sorted(versions, key=version_tuple)


def slice_ids(slices):
    return sorted((s["cpu"], s["subtype"]) for s in slices)


@dataclass
class BuildPlan:
    app: Path
    main: Path
    assets: list[Path] = field(default_factory=list)
    loads: list[str] = field(default_factory=list)
    code_slices: dict = field(default_factory=dict)
    resource_hashes: dict = field(default_factory=dict)


def asset_key(name):
    return unicodedata.normalize("NFC", name.casefold())


def inspect_asset(plan, asset, destination, minimum_ios, report):
    primary = None
    if asset.suffix == ".framework":
        primary = executable(asset)
        if primary.name != asset.stem:
            raise ValueError("Framework executable name must match framework name for Cyan")
    elif asset.suffix == ".dylib":
        primary = asset
    versions = set()
    for path in ([asset] if asset.is_file() else sorted(asset.rglob("*"))):
        if not path.is_file():
            continue
        relative = (destination / path.relative_to(asset)).as_posix()
        with path.open("rb") as stream:
            is_code = stream.read(4) in MAGICS
        if path != primary and not is_code:
            plan.resource_hashes[relative] = sha256(path)
            continue
        slices = inspect_file(path)
        if path == primary:
            if any(s["kind"] != 6 for s in slices):
                raise ValueError(f"{path.name}: injected library must be MH_DYLIB")
            plan.loads.append("@rpath/" + relative.removeprefix("Frameworks/"))
            if asset.suffix == ".dylib":
                for framework in cyan_frameworks(slices):
                    target = "Frameworks/" + framework
                    report["possible_cyan_frameworks"].setdefault(target, []).append(relative)
        plan.code_slices[relative] = slice_ids(slices)
        check_compatibility(relative, slices, report)
        for version in ios_minimums(slices):
            versions.add(version)
            if minimum_ios and version_tuple(version) > version_tuple(minimum_ios):
                compatibility_issue(report, f"{relative}: minimum iOS {version} exceeds the app minimum {minimum_ios}")
        if asset.suffix == ".bundle":
            compatibility_issue(report, f"{relative}: verify your signer signs this executable bundle")
    return sorted(versions, key=version_tuple)


def prepare_plan(ipa, packages, work, report):
    app = extract_ipa(ipa, work / "input")
    info = load_plist(app / "Info.plist")
    main = executable(app)
    report["app"] = {k: info.get(k) for k in ("CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleVersion", "MinimumOSVersion")}
    slices = inspect_file(main)
    if any(s["kind"] != 2 for s in slices):
        raise ValueError("Main app binary must be MH_EXECUTE")
    if any(s["encrypted"] for s in slices):
        raise ValueError("Main executable is encrypted; supply a decrypted IPA")
    minimum = info.get("MinimumOSVersion")
    if not version_tuple(minimum):
        minimum = next(iter(ios_minimums(slices)), None)
    report["app_minimum_ios"] = minimum
    report["possible_cyan_frameworks"] = {}
    plan = BuildPlan(app, main)
    plan.code_slices[main.name] = slice_ids(slices)
    owners = {}
    existing = {asset_key(p.name): p for p in app.iterdir()}
    frameworks = existing.get(asset_key("Frameworks"), app / "Frameworks")
    if frameworks.exists() and not frameworks.is_dir():
        raise ValueError("IPA Frameworks destination is not a directory")
    existing_libraries = {asset_key(p.name) for p in frameworks.glob("*")}
    for index, package in enumerate(packages, 1):
        directory = work / f"package-{index}"
        assets = package_assets(package, directory, info, main.name, report)
        entry = report["packages"][-1]
        owner = f"{entry['input']} ({entry.get('Package', 'unknown package')})"
        for asset in assets:
            key = asset_key(asset.name)
            library = asset.suffix in (".dylib", ".framework")
            destination = Path("Frameworks") / asset.name if library else Path(asset.name)
            if key in owners:
                raise ValueError(f"Duplicate payload {destination.as_posix()} from {owners[key]} and {owner}")
            if key in (existing_libraries if library else existing):
                raise ValueError(f"{destination.as_posix()} from {owner} already exists in IPA; use a clean base IPA")
            owners[key] = owner
            versions = inspect_asset(plan, asset, destination, minimum, report)
            entry["assets"].append({"source": asset.relative_to(directory / "data").as_posix(),
                                    "destination": destination.as_posix(), "minimum_ios": versions})
            plan.assets.append(asset)
    if not plan.loads:
        raise ValueError("Selected DEBs contain no injectable dylib/framework")
    for destination, sources in report["possible_cyan_frameworks"].items():
        key = asset_key(Path(destination).name)
        owner = owners.get(key) or ("the base IPA" if key in existing_libraries else None)
        if owner:
            raise ValueError(f"{destination} from {owner} conflicts with a Cyan support framework for {', '.join(sources)}")
    return plan
