"""Small, read-only Mach-O inspector. No native code from inputs is executed."""
from pathlib import Path
import struct

MAGICS = {bytes.fromhex(x) for x in (
    "cffaedfe", "cefaedfe", "feedfacf", "feedface",
    "cafebabe", "bebafeca", "cafebabf", "bfbafeca",
)}
ARM64 = 0x100000C
ARM64_32 = 0x200000C
ARMV7K = (12, 12)
IOS = 2
WATCHOS = 4
LOADS = {0xC, 0x80000018, 0x8000001F, 0x80000023, 0x20}


class InvalidBinary(ValueError):
    pass


def version(n):
    return f"{n >> 16}.{(n >> 8) & 255}.{n & 255}"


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
    if matches[0]["platform"] not in (None, IOS):
        raise InvalidBinary(f"{label}: not an iOS device binary")
    return matches[0]


def check_watch_device(slices, label):
    if any(s["encrypted"] for s in slices):
        raise InvalidBinary(f"{label}: encrypted watchOS binary")
    for s in slices:
        device_cpu = s["cpu"] in (ARM64_32, ARM64) or (s["cpu"], s["subtype"]) == ARMV7K
        if device_cpu and s["platform"] in (None, WATCHOS):
            return
    raise InvalidBinary(f"{label}: missing a watchOS device slice")
