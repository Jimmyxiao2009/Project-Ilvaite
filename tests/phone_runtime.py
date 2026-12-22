"""Check the ARM runtime and signed Mozilla trust data without touching system stores."""
import hashlib
from pathlib import Path
import sys
from zipfile import ZipFile

from phone_openssl import ArmImage, check

def verify(folder):
    [app] = folder.glob("Ilvaite_*_ARM.appx")
    check(app)
    with ZipFile(folder/"Dependencies"/"Microsoft.VCLibs.ARM.14.00.appx") as v, ZipFile(app) as p:
        exports = {n.lower(): ArmImage(v.read(n)).exports() for n in v.namelist()
                   if n.lower().endswith(".dll")}
        used = {(dll, fn) for n in p.namelist() if n.lower().endswith((".exe", ".dll"))
                for dll, fn in ArmImage(p.read(n)).imports() if dll in exports}
        missing = [pair for pair in used if pair[1] not in exports[pair[0]]]
        if missing or not used:
            raise ValueError(f"VCLibs imports: {missing}")
        print(f"PASS {len(used)} distinct VCLibs imports resolve by name")
        ca = p.read("CA/cacert.pem")
        digest = hashlib.sha256(ca).hexdigest()
        if digest != "e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12":
            raise ValueError("Unknown CA data")
        if ca not in p.read("YtFlowVpnTask.dll"):
            raise ValueError("CA data was not compiled into the application")
        if (b"Mozilla Public License Version 2.0" not in p.read("CA/MPL-2.0.txt")
                or digest.encode() not in p.read("CA/NOTICE.txt")):
            raise ValueError("CA notices missing")
        print(f"PASS {ca.count(b'-----BEGIN CERTIFICATE-----')} bundled roots and notices")

if __name__=="__main__":
    verify(Path(sys.argv[1]))
