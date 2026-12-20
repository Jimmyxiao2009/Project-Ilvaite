"""Inspect a local phone APPX and ARM dependencies. Requires Python 3.10+."""
import hashlib
import struct
import sys
from pathlib import Path
from xml.etree import ElementTree as ET
from zipfile import ZipFile


def require(value, message):
    if not value:
        raise ValueError(message)


def version(value):
    return tuple(map(int, value.split(".")))


def inspect(filename):
    with ZipFile(filename) as z:
        require(z.testzip() is None, "ZIP CRC failure")
        doc = ET.fromstring(z.read("AppxManifest.xml"))
        identity = doc.find("{*}Identity").attrib
        print(filename.name, identity["Name"], identity["Version"], identity.get("ProcessorArchitecture"))
        print("SHA256", hashlib.sha256(filename.read_bytes()).hexdigest())
        require("AppxSignature.p7x" in z.namelist(), "signature missing")
        require(identity.get("ProcessorArchitecture") in ("arm", "neutral"), "wrong architecture")
        families = doc.findall("./{*}Dependencies/{*}TargetDeviceFamily")
        for family in families:
            print("  OS", family.attrib)
        require(any(f.get("Name") in ("Windows.Universal", "Windows.Mobile")
                    and version(f.get("MinVersion")) <= (10, 0, 15063, 0) for f in families),
                "minimum OS above 15063 or unsupported family")
        for name in z.namelist():
            if not name.lower().endswith((".exe", ".dll")):
                continue
            data = z.read(name)
            offset, = struct.unpack_from("<I", data, 60)
            magic, machine = struct.unpack_from("<4sH", data, offset)
            require(magic == b"PE\0\0" and machine == 0x1c4, "not ARMNT: " + name)
            print("  ARMNT", name)
        return identity, doc, set(z.namelist())


def main(folder):
    packages = {}
    for path in sorted(folder.rglob("*.appx")):
        i, doc, names = inspect(path)
        packages[i["Name"]] = (i, doc, names)
    identity, app, names = packages["MobileCore.Ilvaite"]
    require(identity["Publisher"] == "CN=Ilvaite Development", "publisher")
    require(identity["ProcessorArchitecture"] == "arm", "must be ARM")
    os_targets = app.findall("./{*}Dependencies/{*}TargetDeviceFamily")
    require(len(os_targets) == 1 and os_targets[0].get("Name") == "Windows.Mobile"
            and os_targets[0].get("MinVersion") == "10.0.15063.0", "not mobile only")
    require(app.find(".//{*}Task[@Type='vpnClient']") is not None, "no VPN background task")
    require(app.find(".//{*}Capability[@Name='networkingVpnProvider']") is not None, "VPN capability")
    for dep in app.findall("./{*}Dependencies/{*}PackageDependency"):
        print("  Requires", dep.attrib)
        item = packages[dep.get("Name")][0]
        require(version(item["Version"]) >= version(dep.get("MinVersion", "0")), "dependency too old")
        require(item["Publisher"] == dep.get("Publisher", item["Publisher"]), "dependency publisher")
    for prefix in ("libcrypto", "libssl"):
        require(any(Path(n).name.lower().startswith(prefix) and n.lower().endswith(".dll")
                    for n in names), "missing " + prefix)
    print("PASS static package checks. Signature trust and device behavior require separate validation.")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
