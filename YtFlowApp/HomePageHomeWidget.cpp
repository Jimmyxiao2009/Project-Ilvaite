#include "pch.h"
#include "HomePage.h"

#include "DynOutboundHomeWidget.h"
#include "ForwardHomeWidget.h"
#include "NetifHomeWidget.h"
#include "SwitchHomeWidget.h"

namespace winrt::YtFlowApp::implementation
{
    using namespace Windows::UI::Xaml;

    void HomePage::ClearWidgets()
    {
        if (m_widgets.empty()) return;
        for (auto const &[id, handle] : m_widgets)
        {
            if (auto widget = handle.widget.get())
            {
                if (auto routes = widget.try_as<YtFlowApp::SwitchHomeWidget>())
                    get_self<SwitchHomeWidget>(routes)->Detach();
                if (auto nodes = widget.try_as<YtFlowApp::DynOutboundHomeWidget>())
                    get_self<DynOutboundHomeWidget>(nodes)->Detach();
            }
        }
        ConnectedView().SelectedIndex(0);
        auto items = ConnectedView().Items();
        while (items.Size() > 2) items.RemoveAt(1);
        RoutingPanel().Children().Clear();
        NetworkPanel().Children().Clear();
        TrafficPanel().Children().Clear();
        m_widgets.clear();
        NodeSummary().Text(L"管理节点与订阅");
        RouteSummary().Text(L"查看路由设置");
    }

    void HomePage::NodeShortcut_Click(IInspectable const &sender, RoutedEventArgs const &args)
    {
        if (ConnectedView().Items().Size() > 2) ConnectedView().SelectedIndex(1);
        else OpenNodes_Click(sender, args);
    }

    void HomePage::RouteShortcut_Click(IInspectable const &, RoutedEventArgs const &)
    {
        ConnectedView().SelectedItem(RoutePage());
    }

    bool HomePage::BackToOverview()
    {
        if (ConnectedView().Visibility() != Visibility::Visible || ConnectedView().SelectedIndex() <= 0) return false;
        auto page = ConnectedView().SelectedItem().try_as<Controls::PivotItem>();
        if (page)
        {
            auto nodes = page.Content().try_as<YtFlowApp::DynOutboundHomeWidget>();
            if (nodes && get_self<DynOutboundHomeWidget>(nodes)->BackToList()) return true;
        }
        ConnectedView().SelectedIndex(0);
        return true;
    }

    std::optional<HomePage::WidgetHandle> HomePage::CreateWidgetHandle(RpcPluginInfo const &info)
    {
        WidgetHandle handle;
        handle.info = std::make_shared<std::vector<uint8_t>>();
        if (info.plugin == "netif")
        {
            auto widget{winrt::make<NetifHomeWidget>(to_hstring(info.name), handle.info)};
            handle.widget = widget;
            NetworkPanel().Children().Append(std::move(widget));
        }
        else if (info.plugin == "switch")
        {
            auto widget = winrt::make<SwitchHomeWidget>(to_hstring(info.name), handle.info, MakeRequestSender(info.id));
            handle.widget = widget;
            if (info.name == "rule-switch")
            {
                get_self<SwitchHomeWidget>(widget)->m_summary = make_weak(RouteSummary());
                RoutingPanel().Children().InsertAt(0, widget);
            }
            else RoutingPanel().Children().Append(widget);
        }
        else if (info.plugin == "dyn-outbound")
        {
            auto widget =
                winrt::make<DynOutboundHomeWidget>(to_hstring(info.name), handle.info, MakeRequestSender(info.id));
            handle.widget = widget;
            Controls::PivotItem page;
            auto items = ConnectedView().Items();
            if (items.Size() == 2)
            {
                page.Header(box_value(L"节点"));
                get_self<DynOutboundHomeWidget>(widget)->m_summary = make_weak(NodeSummary());
            }
            else page.Header(box_value(to_hstring(info.name)));
            page.Margin(Thickness{0, 0, 0, 0});
            page.Content(widget);
            items.InsertAt(items.Size() - 1, page);
        }
        else if (info.plugin == "forward")
        {
            auto widget = winrt::make<ForwardHomeWidget>(to_hstring(info.name), handle.info);
            handle.widget = widget;
            if (info.name == "proxy-forward") TrafficPanel().Children().InsertAt(0, widget);
            else TrafficPanel().Children().Append(widget);
        }
        else
        {
            return {std::nullopt};
        }
        return handle;
    }
}
