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
    struct DynOutboundInfo
    {
        std::string current_proxy_name;
        uint32_t current_proxy_idx;
    };
    NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(DynOutboundInfo, current_proxy_name, current_proxy_idx)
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
    }

    void DynOutboundHomeWidget::UpdateInfo()
    {
        hstring proxyName;
        try
        {
            DynOutboundInfo const info = nlohmann::json::from_cbor(*m_sharedInfo);
            proxyName = to_hstring(info.current_proxy_name);
        }
        catch (nlohmann::json::type_error)
        {
        }
        if (ProxyNameText().Text() != proxyName)
        {
            PreviewProxyNameText().Text(proxyName);
            ProxyNameText().Text(std::move(proxyName));
        }
    }

    void DynOutboundHomeWidget::UserControl_Loaded(IInspectable const &, RoutedEventArgs const &)
    {
        PluginNameText().Text(m_pluginName);
    }

    fire_and_forget DynOutboundHomeWidget::SelectProxyButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        auto const lifetime = get_strong();
        try
        {
            SelectProxyButton().IsEnabled(false);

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
            VisualStateManager::GoToState(*this, L"DisplayProxySelectionView", false);
            co_return;
        }
        catch (...)
        {
            NotifyException(L"加载节点");
        }
        co_await resume_foreground(lifetime->Dispatcher());
        ClosePicker();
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
        VisualStateManager::GoToState(*this, L"DisplayInfoView", false);
        ProxyItemGridView().ItemsSource(nullptr);
        m_nodes.clear();
        m_keys.clear();
        NodeSearch().Text(L"");
        SelectProxyButton().IsEnabled(true);
    }

    void DynOutboundHomeWidget::ProxySelectionBackButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        if (!m_selecting) ClosePicker();
    }

    fire_and_forget DynOutboundHomeWidget::ProxyItem_Click(IInspectable const &, Controls::ItemClickEventArgs const &args)
    {
        auto const lifetime = get_strong();
        if (m_selecting) co_return;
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
