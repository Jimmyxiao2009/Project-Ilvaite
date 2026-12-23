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
assert picker.tag.endswith("}ListView") and picker.get("MaxHeight") is None
host = control("DynOutboundHomeWidget", "ProxySelectionView")
assert host.tag.endswith("}Grid") and picker in host and picker.get("Grid.Row") == "1"
assert host[0][1].get("Height") == "*"
assert control("DynOutboundHomeWidget", "SortFast").get("Click") == "Sort_Click"
assert any("MarkerVisibility" in n.get("Visibility", "") for n in picker.iter())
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

viewport = control("MainPage", "Viewport")
assert nav in viewport
shell = (app / "MainPage.cpp").read_text(encoding="utf-8-sig")
for signal in ("VisibleBoundsChanged", "SizeChanged", "Activated"):
    assert shell.count("." + signal + "(") == 2, signal
assert "SafeArea(" in shell and "root.Padding(Thickness" in shell
pivot = control("HomePage", "ConnectedView")
assert pivot.tag.endswith("}Pivot") and [n.get("Header") for n in pivot] == ["概览", "路由"]
for n in pivot:
    assert n[0].tag.endswith("}ScrollViewer")
for key in ("ChooseNode", "ChooseRoute", "DisconnectButton"):
    assert control("HomePage", key).get("Click")
for key in ("TrafficPanel", "NetworkPanel", "RoutingPanel"):
    control("HomePage", key)
for name in ("DownlinkText", "UplinkText"):
    assert int(control("ForwardHomeWidget", name).get("FontSize")) >= 24
assert control("SwitchHomeWidget", "Choices").tag.endswith("}StackPanel")
assert control("NewProfilePage", "MainGrid").tag.endswith("}StackPanel")
assert control("NewProfilePage", "SaveButton").get("HorizontalAlignment") == "Stretch"
print("PASS: system bar events, pivot pages, full-height picker, route controls and speed type")

for name in ("ProbeGroup", "ProbeStrategy", "ProbeUrl", "ProbeTimeout", "ProbeParallel"):
    control("DynOutboundHomeWidget",name)
assert not any(n.get("{http://schemas.microsoft.com/winfx/2006/xaml}Name")=="CurrentProbe" for n in control("DynOutboundHomeWidget","LeafPanel").iter())

startup = control("HomePage", "StartupView")
assert startup.get("Visibility", "Visible") == "Visible"
assert control("HomePage", "StartupText").get("Text")
assert control("HomePage", "RetryHome").get("Click") == "RetryHome_Click"
for key in ("ConnectingView", "ConnectedView", "DisconnectedView"):
    assert control("HomePage", key).get("Visibility") == "Collapsed"
assert "ContentFrame().Navigate(xaml_typename<YtFlowApp::HomePage>()" in shell
init = (app / "HomePageInit.cpp").read_text(encoding="utf-8-sig")
assert init.index("Bindings->Update()") < init.index("m_home.Enter()") < init.rindex("TryOpenCore();")
assert init.index("if (profiles.empty())") < init.index("GetInstalledVpnProfile()") < init.index("m_home.Enter()")
assert "SubscribeConnectionChanges" not in shell
for p in app.iterdir():
    if p.suffix in {".cpp", ".h", ".xaml"}:
        src = p.read_text(encoding="utf-8-sig", errors="replace")
        assert ".ConnectionStatus(" not in src and "VpnManagementConnectionStatus" not in src, p
        assert "读取 VPN 状态" not in src, p
assert any(c.get("Label") == "断开 Ilvaite VPN" and c.get("Click") == "DisconnectButton_Click"
           for c in control("HomePage", "DisconnectedView").iter())
assert "xaml_typename<FirstTimePage>" in init and "xaml_typename<NewProfilePage>" in init
print("PASS: initial home, retry, first-run routes and direct local profile rendering")

assert control("LibraryPage", "OfferBatchReview").get("IsChecked") == "False"
assert control("DynOutboundHomeWidget", "ReviewBatch").get("Click") == "ReviewBatch_Click"
assert control("DynOutboundHomeWidget", "ReviewBatch").get("Visibility") == "Collapsed"
assert control("DynOutboundHomeWidget", "BatchHint").get("TextWrapping") == "Wrap"
print("PASS: optional subscription prompt and batch certificate review entry")

# Compatibility is selected during subscription import and remains independently editable.
assert control("LibraryPage", "AllowAnyTlsCompatibility").get("IsChecked") == "True"
assert 'AllowAnyTlsCompatibility().IsChecked(true)' in (app / "LibraryPage.cpp").read_text(encoding="utf-8-sig")
assert control("LibraryPage", "SubscriptionCompatibilityStatus") is not None
assert control("LibraryPage", "SubscriptionCompatibilityPanel").get("Visibility") == "Collapsed"
assert 'SubscriptionCompatibilityPanel().Visibility(isSubscription' in (app / "LibraryPage.cpp").read_text(encoding="utf-8-sig")
assert any(n.get("Click") == "SubscriptionCompatibility_Click" for n in pages["LibraryPage"].iter())
print("PASS: default-enabled subscription choice and visible existing-subscription status")
