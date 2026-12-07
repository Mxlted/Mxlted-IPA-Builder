"""Bounded, path-checked IPA/deb extraction; package scripts are never run."""
import bz2
import gzip
import io
import lzma
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import shutil
import stat
import tarfile
import zipfile

MAX_EXPANDED = 8 * 1024**3
MAX_MEMBERS = 100000


def member_path(name):
    if "\\" in name or ":" in name or any(ord(c) < 32 for c in name):
        raise ValueError("Unsafe archive member name")
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError("Archive path traversal rejected")
    if os.name == "nt" and any(
        part.endswith((" ", ".")) or PureWindowsPath(part).is_reserved()
        or any(c in '<>"|?*' for c in part) for part in p.parts
    ):
        raise ValueError("Archive member cannot be represented on Windows")
    return p


def unique_path(name, seen):
    p = member_path(name)
    key = str(p).casefold()
    if key in seen:
        raise ValueError(f"Duplicate or case-colliding archive member: {p}")
    seen.add(key)
    return p


def extract_ipa(source, dest):
    seen, total = set(), 0
    with zipfile.ZipFile(source) as z:
        if len(z.infolist()) > MAX_MEMBERS:
            raise ValueError("Too many IPA entries")
        for item in z.infolist():
            p = unique_path(item.filename, seen)
            mode = item.external_attr >> 16
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise ValueError("Symlinks/special files in IPA are unsupported")
            total += item.file_size
            if total > MAX_EXPANDED or item.flag_bits & 1:
                raise ValueError("IPA too large or password protected")
            if not p.parts or p.parts[0] != "Payload":
                continue
            out = dest.joinpath(*p.parts)
            if item.is_dir():
                out.mkdir(parents=True, exist_ok=True)
            else:
                out.parent.mkdir(parents=True, exist_ok=True)
                with z.open(item) as src, out.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                out.chmod(0o755 if mode & 0o111 else 0o644)
    apps = list((dest / "Payload").glob("*.app"))
    if len(apps) != 1 or not apps[0].is_dir():
        raise ValueError("IPA must have exactly one Payload/*.app")
    return apps[0]


def ar_members(source):
    with Path(source).open("rb") as f:
        if f.read(8) != b"!<arch>\n":
            raise ValueError("Tweak is not a Debian ar archive; check the download link")
        seen = set()
        for _ in range(100):
            header = f.read(60)
            if not header:
                return
            if len(header) != 60 or header[58:] != b"`\n":
                raise ValueError("Malformed deb ar header")
            name = header[:16].decode("ascii").strip().rstrip("/")
            unique_path(name, seen)
            size = int(header[48:58])
            if not 0 <= size <= 512 * 1024**2:
                raise ValueError("Deb member exceeds 512 MiB")
            value = f.read(size)
            if len(value) != size:
                raise ValueError("Truncated deb")
            if size % 2:
                f.read(1)
            yield name, value
        raise ValueError("Too many deb ar members")


def tar_stream(name, data):
    raw = io.BytesIO(data)
    if name.endswith((".xz", ".lzma")):
        return lzma.LZMAFile(raw)
    if name.endswith(".gz"):
        return gzip.GzipFile(fileobj=raw)
    if name.endswith(".bz2"):
        return bz2.BZ2File(raw)
    if name.endswith(".zst"):
        import zstandard
        return zstandard.ZstdDecompressor().stream_reader(raw)
    if name.endswith(".tar"):
        return raw
    raise ValueError(f"Unsupported deb compression: {name}")


def extract_tar(name, data, dest, *, skip_app_bundles=False):
    seen, total, count = set(), 0, 0
    skipped = []
    with tar_stream(name, data) as raw, tarfile.open(fileobj=raw, mode="r|") as tar:
        for item in tar:
            count += 1
            if count > MAX_MEMBERS:
                raise ValueError("Too many deb files")
            p = unique_path(item.name, seen)
            total += item.size
            if total > MAX_EXPANDED:
                raise ValueError("Expanded deb is too large")
            if not (item.isdir() or item.isfile()):
                raise ValueError("Deb symlinks/hardlinks/special files are unsupported")
            if skip_app_bundles and any(part.casefold().endswith((".app", ".appex")) for part in p.parts):
                if item.isfile():
                    skipped.append(p.as_posix())
                continue
            out = dest.joinpath(*p.parts)
            if item.isdir():
                out.mkdir(parents=True, exist_ok=True)
            else:
                out.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(item) as src, out.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                out.chmod(0o755 if item.mode & 0o111 else 0o644)
    return skipped


def extract_deb(source, dest):
    members = dict(ar_members(source))
    if members.get("debian-binary", b"").strip() != b"2.0":
        raise ValueError("Unsupported Debian package format")
    skipped = []
    for kind in ("control", "data"):
        keys = [n for n in members if n == kind + ".tar" or n.startswith(kind + ".tar.")]
        if len(keys) != 1:
            raise ValueError(f"Deb needs exactly one {kind} archive")
        skipped.extend(extract_tar(keys[0], members[keys[0]], dest / kind, skip_app_bundles=kind == "data"))
    fields = {}
    for line in (dest / "control" / "control").read_text(encoding="utf-8").splitlines():
        if ":" in line and not line.startswith((" ", "\t")):
            key, value = line.split(":", 1)
            fields[key] = value.strip()
    return fields, skipped
