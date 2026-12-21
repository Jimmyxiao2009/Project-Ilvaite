"""Check named ARM32 PE imports against the OpenSSL DLLs in a phone APPX."""
import struct
import sys
from zipfile import ZipFile


class ArmImage:
    def __init__(self, data):
        self.data = data
        pe = self.u32(60)
        if data[pe:pe+4] != b"PE\0\0" or self.u16(pe+4) != 0x1c4:
            raise ValueError("Expected ARMNT")
        opt = pe + 24
        if self.u16(opt) != 0x10b or self.u32(opt+92) < 14:
            raise ValueError("Expected PE32 with data directories")
        self.directories = opt + 96
        start = opt + self.u16(pe+20)
        self.sections = [struct.unpack_from("<III", data, start + 40*i + 12)
                         for i in range(self.u16(pe+6))]

    def u16(self, pos):
        return struct.unpack_from("<H", self.data, pos)[0]

    def u32(self, pos):
        return struct.unpack_from("<I", self.data, pos)[0]

    def offset(self, rva):
        for base, size, raw in self.sections:
            if base <= rva < base + size:
                return raw + rva - base
        raise ValueError(f"Unmapped RVA {rva:x}")

    def string(self, rva):
        start = self.offset(rva)
        return self.data[start:self.data.index(b"\0", start)].decode("ascii")

    def exports(self):
        directory = self.offset(self.u32(self.directories))
        table = self.offset(self.u32(directory + 32))
        return {self.string(self.u32(table + 4*i))
                for i in range(self.u32(directory + 24))}

    def imports(self):
        for index, stride in ((1, 20), (13, 32)):
            rva = self.u32(self.directories + 8*index)
            if not rva:
                continue
            pos = self.offset(rva)
            while any(self.data[pos:pos+stride]):
                if index == 1:
                    lookup, _, _, name, iat = struct.unpack_from("<5I", self.data, pos)
                    lookup = lookup or iat
                else:
                    attr, name, _, _, lookup = struct.unpack_from("<5I", self.data, pos)
                    if not attr & 1:
                        raise ValueError("Expected RVA delay imports")
                dll = self.string(name).lower()
                p = self.offset(lookup)
                while (value := self.u32(p)):
                    symbol = f"#{value & 0xffff}" if value >> 31 else self.string(value + 2)
                    yield dll, symbol
                    p += 4
                pos += stride


def check(path):
    with ZipFile(path) as z:
        images = {n.lower(): ArmImage(z.read(n)) for n in z.namelist()
                  if n.lower().endswith((".exe", ".dll"))}
    prefixes = ("libcrypto-", "libssl-")
    exports = {n: image.exports() for n, image in images.items() if n.startswith(prefixes)}
    used = set()
    for name, image in images.items():
        for dll, symbol in image.imports():
            if dll.startswith(prefixes):
                if symbol not in exports.get(dll, set()):
                    raise ValueError(f"{name} cannot resolve {dll}!{symbol}")
                used.add((dll, symbol))
    for prefix in prefixes:
        count = sum(dll.startswith(prefix) for dll, _ in used)
        if not count:
            raise ValueError(f"No {prefix} imports")
        print(f"PASS {count} distinct {prefix} imports resolve by name")


if __name__ == "__main__":
    check(sys.argv[1])
