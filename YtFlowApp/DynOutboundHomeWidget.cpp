#include "pch.h"
#include "DynOutboundHomeWidget.h"
#if __has_include("DynOutboundHomeWidget.g.cpp")
#include "DynOutboundHomeWidget.g.cpp"
#endif

#include "DynOutboundProxyModel.h"
#include "UI.h"
#include "PhoneUi.h"

using namespace winrt;
using namespace Windows::UI::Xaml;

namespace winrt::YtFlowApp::implementation
{
    struct DynOutboundProxy
    {
        std::string name;
        uint32_t idx;
        uint32_t id;
        uint32_t group_id;
        std::string group_name;
    };
    NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(DynOutboundProxy, name, idx, id, group_id, group_name)
    struct DynOutboundListProxiesRes
    {
        std::vector<DynOutboundProxy> proxies;
        // TODO: fixed outbounds
    };
    NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(DynOutboundListProxiesRes, proxies)

    DynOutboundHomeWidget::DynOutboundHomeWidget(hstring pluginName, std::shared_ptr<std::vector<uint8_t>> sharedInfo,
                                                 RequestSender sendRequest)
        : m_pluginName(std::move(pluginName)), m_sharedInfo(std::move(sharedInfo)),
          m_sendRequest(std::move(sendRequest))
    {
        InitializeComponent();
    }

    void DynOutboundHomeWidget::UpdateInfo()
    {
        try
        {
            auto const doc = nlohmann::json::from_cbor(*m_sharedInfo);
            auto const &name = doc.at("current_proxy_name");
            auto const label = name.is_string() ? to_hstring(name.get<std::string>()) : hstring{L"尚未选择"};
            if (ProxyNameText().Text() != label) ProxyNameText().Text(label);
            auto const &probe = doc.at("probe");
            auto const running = probe.at("running").get<bool>();
            auto const automatic = probe.at("automatic").get<bool>();
            auto const done = probe.at("done").get<uint32_t>();
            auto const &delays = probe.at("delays");
            if (AutoSwitch().IsOn() != automatic)
            {
                m_syncing = true;
                AutoSwitch().IsOn(automatic);
                m_syncing = false;
            }
            if (running != m_running)
            {
                m_running = running;
                ProbeButton().Content(box_value(running ? hstring{L"停止测速"} : hstring{L"全部测速"}));
                ProbeProgress().Visibility(running ? Visibility::Visible : Visibility::Collapsed);
            }
            ProbeProgress().Maximum(static_cast<double>(delays.size() + (delays.empty() ? 1 : 0)));
            ProbeProgress().Value(done);
            uint32_t passed = 0;
            int best = 0;
            for (auto const &d : delays)
            {
                int const ms = d.get<int>();
                if (ms > 0)
                {
                    ++passed;
                    if (!best || best > ms) best = ms;
                }
            }
            hstring status;
            if (running) status = hstring{L"正在测速  "} + to_hstring(done) + L" / " + to_hstring(delays.size());
            else if (probe.at("switch_error").get<bool>()) status = L"切换失败，已保留原节点";
            else if (done && passed)
            {
                status = to_hstring(passed) + L" 个可用 · 最低 " + to_hstring(best) + L" ms";
                if (probe.at("switched").get<bool>()) status = status + L" · 已自动选择";
            }
            else if (done) status = L"未测到可用节点，已保留原选择";
            else status = L"点“全部测速”检查所有节点";
            if (ProbeStatus().Text() != status) ProbeStatus().Text(status);
            for (auto const &node : m_nodes)
            {
                auto model = get_self<DynOutboundProxyModel>(node);
                auto idx = model->Idx();
                model->SetLatency(idx < delays.size() ? delays[idx].get<int>() : 0, running);
            }
        }
        catch (...)
        {
            ProbeStatus().Text(L"暂时无法读取测速状态");
        }
    }

    void DynOutboundHomeWidget::Probe_Click(IInspectable const &, RoutedEventArgs const &)
    {
        RunProbe(m_running, AutoSwitch().IsOn());
    }

    void DynOutboundHomeWidget::AutoSwitch_Toggled(IInspectable const &, RoutedEventArgs const &)
    {
        if (!m_syncing) RunProbe(!AutoSwitch().IsOn(), AutoSwitch().IsOn());
    }

    fire_and_forget DynOutboundHomeWidget::RunProbe(bool stop, bool automatic)
    {
        auto const lifetime = get_strong();
        if (m_busy || m_selecting) co_return;
        m_busy = true;
        ProbeButton().IsEnabled(false);
        AutoSwitch().IsEnabled(false);
        SelectProxyButton().IsEnabled(false);
        try
        {
            if (!stop && m_nodes.empty()) co_await LoadNodes();
            if (stop || !m_nodes.empty())
            {
                co_await lifetime->m_sendRequest(stop ? "stop_probe" : "probe", nlohmann::json::to_cbor(automatic));
            }
        }
        catch (...)
        {
            NotifyException(L"测速");
        }
        co_await resume_foreground(lifetime->Dispatcher());
        m_busy = false;
        ProbeButton().IsEnabled(true);
        AutoSwitch().IsEnabled(true);
        SelectProxyButton().IsEnabled(m_nodes.empty());
        UpdateInfo();
    }

    fire_and_forget DynOutboundHomeWidget::SelectProxyButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        auto const lifetime = get_strong();
        if (m_busy) co_return;
        m_busy = true;
        SelectProxyButton().IsEnabled(false);
        ProbeButton().IsEnabled(false);
        AutoSwitch().IsEnabled(false);
        try
        {
            co_await LoadNodes();
        }
        catch (...)
        {
            NotifyException(L"加载节点");
        }
        co_await resume_foreground(lifetime->Dispatcher());
        m_busy = false;
        SelectProxyButton().IsEnabled(m_nodes.empty());
        ProbeButton().IsEnabled(true);
        AutoSwitch().IsEnabled(true);
    }

    Windows::Foundation::IAsyncAction DynOutboundHomeWidget::LoadNodes()
    {
        auto const lifetime = get_strong();
        auto const res = co_await lifetime->m_sendRequest("list_proxies", nlohmann::json::to_cbor(nullptr));
        co_await resume_background();
        const auto [proxies] = nlohmann::json::from_cbor(res).get<DynOutboundListProxiesRes>();
        std::vector<YtFlowApp::DynOutboundProxyModel> models;
        std::vector<std::wstring> keys;
        models.reserve(proxies.size());
        keys.reserve(proxies.size());
        for (auto const &item : proxies)
        {
            auto name = to_hstring(item.name);
            auto group = to_hstring(item.group_name);
            keys.push_back(PhoneUi::SearchKey(std::wstring(name) + L"\n" + std::wstring(group)));
            models.push_back(make<DynOutboundProxyModel>(item.idx, name, group));
        }
        co_await resume_foreground(lifetime->Dispatcher());
        m_nodes = std::move(models);
        m_keys = std::move(keys);
        ShowMatches();
        ProxySelectionView().Visibility(Visibility::Visible);
        UpdateInfo();
    }

    void DynOutboundHomeWidget::ShowMatches()
    {
        auto query = PhoneUi::SearchKey(std::wstring(NodeSearch().Text()));
        std::vector<YtFlowApp::DynOutboundProxyModel> matches;
        for (size_t i = 0; i < m_keys.size(); ++i)
        {
            if (m_keys[i].find(query) != std::wstring::npos) matches.push_back(m_nodes[i]);
        }
        NoNodes().Text(m_nodes.empty() ? L"请先在“节点”中导入链接或订阅" : L"未找到匹配的节点");
        NoNodes().Visibility(matches.empty() ? Visibility::Visible : Visibility::Collapsed);
        ProxyItemGridView().ItemsSource(single_threaded_observable_vector(std::move(matches)));
    }

    void DynOutboundHomeWidget::NodeSearch_TextChanged(IInspectable const &, Controls::TextChangedEventArgs const &)
    {
        if (!m_nodes.empty()) ShowMatches();
    }

    void DynOutboundHomeWidget::ClosePicker()
    {
        ProxySelectionView().Visibility(Visibility::Collapsed);
        ProxyItemGridView().ItemsSource(nullptr);
        m_nodes.clear();
        m_keys.clear();
        NodeSearch().Text(L"");
        SelectProxyButton().IsEnabled(true);
    }

    void DynOutboundHomeWidget::ProxySelectionBackButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        if (!m_selecting && !m_busy) ClosePicker();
    }

    fire_and_forget DynOutboundHomeWidget::ProxyItem_Click(IInspectable const &, Controls::ItemClickEventArgs const &args)
    {
        auto const lifetime = get_strong();
        if (m_selecting || m_busy) co_return;
        m_selecting = true;
        bool success = false;
        try
        {
            auto const proxyIdx = args.ClickedItem().as<DynOutboundProxyModel>()->Idx();
            auto const res = co_await lifetime->m_sendRequest("select", nlohmann::json::to_cbor(proxyIdx));
            if (auto const doc = nlohmann::json::from_cbor(res); doc.is_string())
            {
                NotifyUser(to_hstring(doc.get<std::string_view>()), L"切换节点失败");
            }
            else success = true;
        }
        catch (...)
        {
            NotifyException(L"切换节点");
        }
        co_await resume_foreground(lifetime->Dispatcher());
        m_selecting = false;
        if (success) ClosePicker();
    }
}
