"""python build_geosite.py dlc.dat.xz
https://github.com/v2fly/domain-list-community/releases/tag/20261221094014
Input and output data under MIT, see geosite.LICENSE.
"""
import hashlib
import lzma
import struct
import sys
from pathlib import Path


def fields(data):
    it = iter(data)

    def varint():
        result = 0
        for shift in range(0, 64, 7):
            b = next(it)
            result |= (b & 127) << shift
            if b < 128:
                return result
        raise ValueError("varint")

    while (key := next(it, None)) is not None:
        assert key < 128 and key & 7 in (0, 2)
        yield key >> 3, varint() if key & 7 == 0 else bytes(next(it) for _ in range(varint()))


def block(values):
    data = bytearray()
    offsets = [0]
    for s in sorted(values):
        data.extend(s)
        offsets.append(len(data))
    return struct.pack('<I', len(values)) + b''.join(i.to_bytes(3, 'little') for i in offsets) + data


def build(source):
    sites = {}
    for tag, site in fields(source):
        assert tag == 1
        groups = [set() for _ in range(4)]
        for key, entry in fields(site):
            if key == 1:
                name = entry.lower()
            else:
                assert key == 2
                rule = dict(fields(entry))
                kind = rule.get(1, 0)
                value = rule[2]
                assert value and b'\0' not in value
                groups[kind].add(value if kind == 1 else value.lower())
        assert name not in sites
        sites[name] = b''.join(map(block, groups))
    return block([name + b'\0' + site for name, site in sites.items()])


if __name__ == '__main__':
    raw = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != '0ad49e49bc5eda1580ec7d02231ddb0c989d86d82c2cb3b1496a5df88d485ca0':
        sys.exit("Unexpected domain list")
    out = build(lzma.decompress(raw))
    Path(__file__).with_name('geosite.bin').write_bytes(out)
    print(len(out), hashlib.sha256(out).hexdigest())
