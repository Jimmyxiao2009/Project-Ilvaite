"""Check the home fix and upgrade identity in two signed ARM release directories."""
import sys
from pathlib import Path
from xml.etree import ElementTree as ET
from zipfile import ZipFile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inspect(folder, check_home=False):
    [package] = folder.glob("Ilvaite_*_ARM.appx")
    with ZipFile(package) as z:
        xml = ET.fromstring(z.read("AppxManifest.xml"))
        identity = dict(xml.find("{*}Identity").attrib)
        version = tuple(map(int, identity.pop("Version").split(".")))
        phone = dict(xml.find("{*}PhoneIdentity").attrib)
        families = [n.attrib for n in xml.findall("./{*}Dependencies/{*}TargetDeviceFamily")]
        deps = [n.attrib for n in xml.findall("./{*}Dependencies/{*}PackageDependency")]
        require(identity["ProcessorArchitecture"] == "arm", "expected ARM")
        require("AppxSignature.p7x" in z.namelist(), "missing signature")
        if check_home:
            pri, exe = z.read("resources.pri"), z.read("YtFlowApp.exe")
            require(b"HomePage.xbf" in pri, "missing compiled home page")
            for control in ("StartupView", "StartupText", "RetryHome", "重新读取",
                            "ConnectedView", "DisconnectedView", "ConnectingView"):
                require(control.encode("utf-16-le") in pri, "missing XAML resource " + control)
            for message in ("正在打开本地配置库…", "正在读取本地配置…", "代理内核运行中"):
                require(message.encode("utf-16-le") in exe, "missing home text " + message)
            if version >= (2, 0, 0, 5):
                for control in ("ReviewBatch", "OfferBatchReview", "BatchHint"):
                    require(control.encode("utf-16-le") in pri, "missing review control " + control)
                for method in (b"review_batch", b"reload_batch"):
                    require(method in exe, "missing batch RPC " + method.decode())
            for removed in ("正在读取 VPN 状态…", "VPN 状态更新中断。请重新读取。"):
                require(removed.encode("utf-16-le") not in exe, "old status wait still present")
    return version, (identity, phone, families, deps, (folder / "Ilvaite.cer").read_bytes())


def verify(previous, current):
    old, before = inspect(previous)
    new, after = inspect(current, True)
    require(new > old, "version must increase")
    require(before == after, "identity, phone ID, OS, dependency or certificate changed")
    print("PASS: compiled home resources and status messages,", old, "to", new,
          "identity, phone ID, OS, dependency declarations and certificate match")


if __name__ == "__main__":
    verify(Path(sys.argv[1]), Path(sys.argv[2]))
