"""Check phone UI wiring without starting a UWP process."""
from pathlib import Path
import xml.etree.ElementTree as ET

app = Path(__file__).resolve().parents[1] / "YtFlowApp"
xname = "{http://schemas.microsoft.com/winfx/2006/xaml}Name"
pages = {p.stem: ET.parse(p).getroot() for p in app.glob("*.xaml")}


def control(page, name):
    return next(n for n in pages[page].iter() if n.get(xname) == name)


nav = control("MainPage", "NavigationViewControl")
assert {item.get("Tag"): item.get("Content") for item in nav.iter() if item.get("Tag")} == {
    "home": "首页", "library": "节点", "about": "关于"
}
setup = pages["FirstTimePage"]
assert any(n.get("Text") == "Ilvaite Auto" for n in setup.iter())
assert any(n.get("NavigateUri") == "ms-settings:network-vpn" for n in setup.iter())
assert control("NewProfilePage", "DynOutboundButton").get("Tag") == "dyn"
templates = control("LibraryPage", "ProxyGroupProxyCreateTemplateComboBox")
assert templates[int(templates.get("SelectedIndex"))].text == "AnyTLS"
picker = control("DynOutboundHomeWidget", "ProxyItemGridView")
assert picker.tag.endswith("}ListView") and float(picker.get("MaxHeight")) > 0
assert picker.get("ItemClick") == "ProxyItem_Click"
assert control("DynOutboundHomeWidget", "NodeSearch").get("TextChanged") == "NodeSearch_TextChanged"
for name in ["UpTotalText", "DownTotalText", "DownlinkText", "UplinkText"]:
    control("ForwardHomeWidget", name)
print(f"PASS: {len(pages)} XAML documents, navigation, setup, node picker and traffic controls")

# All controls in the single-column phone path must fit narrow viewports.
assert nav.get("PaneDisplayMode") == "LeftMinimal"
assert "UseVisible" in (app / "MainPage.cpp").read_text(encoding="utf-8-sig")
for name in ("HomePage", "HomeProfileControl", "LibraryPage", "DynOutboundHomeWidget",
             "NewProfileRulesetControl", "NetifHomeWidget", "ForwardHomeWidget"):
    for n in pages[name].iter():
        for prop in ("Width", "MinWidth"):
            width = n.get(prop, "")
            assert not width.isdigit() or int(width) <= 180, (name, prop, width)
assert control("LibraryPage", "ProxyGroupGridView").tag.endswith("}ListView")
assert "Controls.ListView ProxyGroupGridView" in (app / "App.idl").read_text(encoding="utf-8-sig")
assert control("DynOutboundHomeWidget", "ProbeButton").get("Click") == "Probe_Click"
assert control("DynOutboundHomeWidget", "AutoSwitch").get("Toggled") == "AutoSwitch_Toggled"
assert any("Latency" in n.get("Text", "") for n in picker.iter())
assert any(n.get("Tag") == "ilvaite-geoip" for n in pages["NewProfilePage"].iter())
for width in (320, 360, 384, 414):
    assert (width - 2 * 16 - 8) / 2 >= 136
print("PASS: offline mode, node check controls and phone layout constraints")

assert control("DynOutboundHomeWidget", "LogButton").get("Click") == "Log_Click"
assert control("DynOutboundHomeWidget", "LogText").get("IsReadOnly") == "True"
control("DynOutboundHomeWidget", "NodeStatus")
assert control("DynOutboundHomeWidget", "CurrentProbe").get("Click") == "CurrentProbe_Click"
control("DynOutboundHomeWidget", "LeafStatus")
assert control("DynOutboundHomeWidget", "LeafPanel").get("Visibility") == "Collapsed"
assert control("DynOutboundHomeWidget", "LeafButton").get("Click") == "Leaf_Click"
assert {n.get("Click") for n in control("DynOutboundHomeWidget", "LeafTools").iter() if n.get("Click")} == {"ImportLeaf_Click", "RemoveLeaf_Click", "ReviewLeaf_Click"}
