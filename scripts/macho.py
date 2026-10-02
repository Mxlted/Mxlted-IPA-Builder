"""Small, read-only Mach-O inspector. No native code from inputs is executed."""
from pathlib import Path
import struct

MAGICS = {bytes.fromhex(x) for x in (
    "cffaedfe", "cefaedfe", "feedfacf", "feedface",
    "cafebabe", "bebafeca", "cafebabf", "bfbafeca",
)}
ARM64 = 0x100000C
LOADS = {0xC, 0x80000018, 0x8000001F, 0x80000023, 0x20}


class InvalidBinary(ValueError):
    pass


def version(n):
    return f"{n >> 16}.{(n >> 8) & 255}.{n & 255}"


def version_tuple(value):
    parts = str(value).split(".")
    if not 1 <= len(parts) <= 3 or not all(x.isdigit() for x in parts):
        raise ValueError(f"Invalid OS version: {value}")
    return tuple(map(int, parts)) + (0,) * (3 - len(parts))


def inspect_bytes(data):
    if bytes(data[:4]) not in MAGICS:
        raise InvalidBinary("Not a Mach-O binary")
    if bytes(data[:4]) in {bytes.fromhex(x) for x in ("cafebabe", "bebafeca", "cafebabf", "bfbafeca")}:
        endian = ">" if data[0] == 0xCA else "<"
        wide = data[:4] in (bytes.fromhex("cafebabf"), bytes.fromhex("bfbafeca"))
        if len(data) < 8:
            raise InvalidBinary("Truncated fat header")
        count = struct.unpack_from(endian + "I", data, 4)[0]
        stride = 32 if wide else 20
        if not 1 <= count <= 32 or 8 + count * stride > len(data):
            raise InvalidBinary("Invalid fat slice table")
        result, ranges = [], []
        for i in range(count):
            pos = 8 + i * stride
            cpu, sub = struct.unpack_from(endian + "II", data, pos)
            offset, size = struct.unpack_from(endian + ("QQ" if wide else "II"), data, pos + 8)
            if size < 28 or offset < 8 + count * stride or offset + size > len(data):
                raise InvalidBinary("Fat slice outside file")
            if any(offset < b and offset + size > a for a, b in ranges):
                raise InvalidBinary("Overlapping fat slices")
            ranges.append((offset, offset + size))
            child = inspect_bytes(data[offset:offset + size])
            if len(child) != 1 or (child[0]["cpu"], child[0]["subtype"]) != (cpu, sub & 0xFFFFFF):
                raise InvalidBinary("Fat slice header mismatch")
            result.extend(child)
        return result
    endian = "<" if data[:1] in (b"\xcf", b"\xce") else ">"
    wide = data[:4] in (bytes.fromhex("cffaedfe"), bytes.fromhex("feedfacf"))
    header = 32 if wide else 28
    if len(data) < header:
        raise InvalidBinary("Truncated Mach-O header")
    _, cpu, sub, kind, count, size, _ = struct.unpack_from(endian + "7I", data)
    if count > 10000 or header + size > len(data):
        raise InvalidBinary("Invalid load command table")
    info = dict(cpu=cpu, subtype=sub & 0xFFFFFF, kind=kind, encrypted=False,
                dependencies=[], rpaths=[], minimum_os=None, platform=None, install_name=None)
    pos = header
    for _ in range(count):
        if pos + 8 > header + size:
            raise InvalidBinary("Truncated load command")
        cmd, length = struct.unpack_from(endian + "II", data, pos)
        if length < 8 or length % 4 or pos + length > header + size:
            raise InvalidBinary("Invalid load command length")
        def require(n):
            if length < n:
                raise InvalidBinary("Short load command")
        if cmd in LOADS | {0xD, 0x8000001C}:
            require(12 if cmd == 0x8000001C else 24)
            offset = struct.unpack_from(endian + "I", data, pos + 8)[0]
            if not 12 <= offset < length:
                raise InvalidBinary("Invalid load command string offset")
            raw = data[pos + offset:pos + length]
            if b"\0" not in raw:
                raise InvalidBinary("Unterminated load command string")
            name = raw.split(b"\0", 1)[0].decode("utf-8")
            if cmd == 0x8000001C:
                info["rpaths"].append(name)
            elif cmd == 0xD:
                info["install_name"] = name
            else:
                info["dependencies"].append({"path": name, "weak": cmd == 0x80000018})
        elif cmd in (0x21, 0x2C):
            require(20)
            info["encrypted"] |= struct.unpack_from(endian + "I", data, pos + 16)[0] != 0
        elif cmd == 0x32:
            require(24)
            platform, minimum = struct.unpack_from(endian + "II", data, pos + 8)
            info.update(platform=platform, minimum_os=version(minimum))
        elif cmd in (0x24, 0x25, 0x2F, 0x30):
            require(16)
            info.update(platform={0x24: 1, 0x25: 2, 0x2F: 3, 0x30: 4}[cmd],
                        minimum_os=version(struct.unpack_from(endian + "I", data, pos + 8)[0]))
        pos += length
    if pos != header + size:
        raise InvalidBinary("Load command count/size mismatch")
    return [info]


def inspect_file(path):
    return inspect_bytes(Path(path).read_bytes())


def binaries(root):
    for path in sorted(Path(root).rglob("*")):
        if path.is_file():
            with path.open("rb") as f:
                magic = f.read(4)
            if magic in MAGICS:
                yield path, inspect_file(path)


def arm64(slices, label):
    matches = [s for s in slices if s["cpu"] == ARM64 and s["subtype"] == 0]
    if len(matches) != 1:
        raise InvalidBinary(f"{label}: requires one ordinary arm64 slice (arm64e alone is unsupported)")
    if any(s["encrypted"] for s in slices):
        raise InvalidBinary(f"{label}: encrypted Mach-O; supply a decrypted IPA, not an App Store download")
    if matches[0]["platform"] not in (None, 2):
        raise InvalidBinary(f"{label}: not an iOS device binary")
    return matches[0]


def system_library(name):
    # Do not bless jailbreak libraries merely because they live under /usr/lib.
    if name.startswith("/System/Library/"):
        return True
    if name.startswith(("/usr/lib/swift/libswift", "/usr/lib/system/libsystem_")):
        return True
    return name in {"/usr/lib/" + leaf for leaf in (
        "libobjc.A.dylib", "libSystem.B.dylib", "libc++.1.dylib", "libc++abi.dylib",
        "libz.1.dylib", "libz.dylib", "libsqlite3.dylib", "libsqlite3.0.dylib",
        "libcompression.dylib", "libxml2.2.dylib", "libxml2.dylib", "libicucore.A.dylib",
        "libiconv.2.dylib", "libiconv.dylib", "libbz2.1.0.dylib", "libbz2.dylib",
        "libresolv.9.dylib", "libresolv.dylib", "libcurl.4.dylib", "libcurl.dylib",
        "libxslt.1.dylib", "libexslt.0.dylib", "libstdc++.6.dylib", "libstdc++.dylib",
        "libncurses.5.4.dylib", "libncurses.dylib", "libnetwork.dylib", "libarchive.2.dylib",
        "libMobileGestalt.dylib", "libIOReport.dylib", "libAXSafeCategoryBundle.dylib",
    )}


def audit_dependencies(app, main, inventory):
    """Resolve static dependencies with each executable's runpath stack.

    System images reside in the device's dyld cache and cannot be verified here.
    Missing weak non-system dependencies fail too: tweak code may call them.
    """
    app, main = Path(app).resolve(), Path(main).resolve()
    images = {p.resolve(): arm64(s, str(p.relative_to(app))) for p, s in inventory}
    if main not in images:
        raise InvalidBinary("Missing main executable")
    visited = set()
    def expand(value, loader, executable):
        for token, base in (("@loader_path", loader.parent), ("@executable_path", executable.parent)):
            if value == token or value.startswith(token + "/"):
                candidate = (base / value[len(token):].lstrip("/")).resolve()
                if not candidate.is_relative_to(app):
                    raise InvalidBinary("Library path escapes the app")
                return candidate
        return None
    def walk(loader, executable, inherited, chain):
        if loader in chain:
            return
        info = images[loader]
        local = []
        for rp in info["rpaths"]:
            expanded = expand(rp, loader, executable)
            if expanded is not None:
                local.append(expanded)
            elif rp in ("/usr/lib/swift", "/usr/lib", "/System/Library/Frameworks", "/System/Library/PrivateFrameworks"):
                local.append(Path(rp))
        paths = tuple(dict.fromkeys(local + list(inherited)))
        state = (loader, executable, paths)
        if state in visited:
            return
        visited.add(state)
        for dep in info["dependencies"]:
            name = dep["path"]
            if system_library(name):
                continue
            if name.startswith("@rpath/"):
                if any(system_library((rp / name[7:]).as_posix()) for rp in paths):
                    continue
                candidates = [(rp / name[7:]).resolve() for rp in paths]
            else:
                item = expand(name, loader, executable)
                candidates = [item] if item is not None else []
            resolved = next((p for p in candidates if p in images), None)
            if resolved is None:
                raise InvalidBinary(f"{loader.relative_to(app)}: unresolved dependency {name}. "
                                    "Provide its jailed-compatible dependency package or use another tweak build.")
            walk(resolved, executable, paths, chain | {loader})
    walk(main, main, (), set())
    for path, info in images.items():
        if info["kind"] == 2 and path != main:
            walk(path, path, (), set())
    # Also check bundled libraries only opened through dlopen; the static scan
    # cannot prove that runtime dlopen strings or symbols will work.
    reached = {state[0] for state in visited}
    inherited = tuple(filter(None, (expand(p, main, main) for p in images[main]["rpaths"])))
    for path in images.keys() - reached:
        walk(path, main, inherited, set())
    return len(images)
