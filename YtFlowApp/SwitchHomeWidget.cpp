#include "pch.h"
#include "SwitchHomeWidget.h"
#if __has_include("SwitchHomeWidget.g.cpp")
#include "SwitchHomeWidget.g.cpp"
#endif

#include "CoreRpc.h"
#include "SwitchChoiceItem.h"
#include "UI.h"

using namespace winrt;
using namespace Windows::UI::Xaml;
using namespace Controls;
using namespace Primitives;

namespace winrt::YtFlowApp::implementation
{
    SwitchHomeWidget::SwitchHomeWidget()
    {
        InitializeComponent();
    }
    SwitchHomeWidget::SwitchHomeWidget(hstring pluginName, std::shared_ptr<std::vector<uint8_t>> sharedInfo,
                                       RequestSender sendRequest)
        : m_sharedInfo(std::move(sharedInfo)), m_sendRequest(std::move(sendRequest))
    {
        InitializeComponent();

        m_name = pluginName;
        if (m_name == L"rule-switch") pluginName = L"流量路由";
        if (m_name == L"udp-proxy-switch") pluginName = L"UDP 流量";
        PluginNameText().Text(pluginName);
    }

    void SwitchHomeWidget::Render(uint32_t index)
    {
        if (index >= m_labels.size()) return;
        m_current = index;
        Choices().Children().GetAt(index).as<RadioButton>().IsChecked(true);
        if (auto summary = m_summary.get()) summary.Text(m_labels[index]);
    }

    void SwitchHomeWidget::UpdateInfo()
    {
        SwitchInfo info = nlohmann::json::from_cbor(*m_sharedInfo);
        if (info.current >= info.choices.size()) return;
        // The choices belong to this plugin instance and are immutable.
        if (m_labels.empty())
        {
            bool const emptyPreset = info.choices.size() >= 4 && info.choices[3].name == "OfflineCN";
            for (auto const &choice : info.choices)
            {
                hstring name = to_hstring(choice.name), detail = to_hstring(choice.description);
                if (m_name == L"rule-switch")
                {
                    if (choice.name == "Rule")
                    {
                        name = emptyPreset ? L"按配置 · 无规则" : L"智能分流";
                        detail = emptyPreset ? L"此配置默认走代理，按地区分流请选大陆直连" : L"按配置中的规则决定直连或代理";
                    }
                    if (choice.name.rfind("Clash#", 0) == 0)
                    {
                        auto const withDns = choice.name.find("/dns-") != std::string::npos;
                        name = hstring{withDns ? L"订阅规则和 DNS · " : L"订阅规则 · "} +
                               to_hstring(choice.name.substr(0, choice.name.find('@')));
                    }
                    if (choice.name == "OfflineCN")
                    {
                        name = L"大陆直连 · 离线 GeoIP";
                        detail = L"用当前网络的 DNS 解析域名。大陆 IP 直连，其余及解析失败走代理";
                    }
                    if (choice.name == "Proxy") { name = L"全局代理"; detail = L"忽略分流规则，使用当前节点"; }
                    if (choice.name == "Direct") { name = L"全部直连"; detail = L"保留 VPN 隧道，不经过代理节点"; }
                }
                else if (m_name == L"udp-proxy-switch")
                {
                    if (choice.name == "On") { name = L"跟随路由"; detail = L"与 TCP 使用相同的路由模式"; }
                    if (choice.name == "Off") { name = L"始终直连"; detail = L"即使使用全局代理，UDP 也直连"; }
                }
                RadioButton option;
                option.MinHeight(56);
                option.HorizontalAlignment(Windows::UI::Xaml::HorizontalAlignment::Stretch);
                option.HorizontalContentAlignment(Windows::UI::Xaml::HorizontalAlignment::Stretch);
                StackPanel content;
                TextBlock title, subtitle;
                title.Text(name);
                title.FontSize(18);
                title.TextWrapping(TextWrapping::Wrap);
                subtitle.Text(detail);
                subtitle.FontSize(14);
                subtitle.Opacity(0.74);
                subtitle.TextWrapping(TextWrapping::Wrap);
                content.Children().Append(title);
                content.Children().Append(subtitle);
                option.Content(content);
                auto const index = static_cast<uint32_t>(m_labels.size());
                option.Click([weak = get_weak(), index](auto const &, auto const &) {
                    if (auto self = weak.get()) self->Choose(index);
                });
                m_labels.push_back(name);
                Choices().Children().Append(option);
            }
        }
        if (m_busy) m_observed = info.current;
        else Render(info.current);
    }

    fire_and_forget SwitchHomeWidget::Choose(uint32_t index)
    {
        if (m_detached || m_busy || index == m_current || index >= m_labels.size()) co_return;
        auto dispatcher = Dispatcher();
        m_observed.reset();
        auto lifetime = get_strong();
        m_busy = true;
        for (auto const &child : Choices().Children()) child.as<RadioButton>().IsEnabled(false);
        SwitchStatus().Text(L"正在切换…");
        bool accepted = false;
        try
        {
            auto const reply = co_await lifetime->m_sendRequest("set_mode", nlohmann::json::to_cbor(index));
            auto const applied = nlohmann::json::from_cbor(reply);
            accepted = applied.is_number_unsigned() && applied.get<uint32_t>() == index;
        }
        catch (...) { accepted = false; }
        co_await resume_foreground(dispatcher);
        if (m_detached) co_return;
        const auto actual = m_observed.value_or(accepted ? index : m_current);
        Render(actual);
        SwitchStatus().Text(actual == index ? L"" : L"未确认切换，已保留内核上次确认的模式");
        for (auto const &child : Choices().Children()) child.as<RadioButton>().IsEnabled(true);
        m_busy = false;
    }
}
