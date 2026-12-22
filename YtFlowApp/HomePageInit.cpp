#include "pch.h"
#include "HomePage.h"
#include "LiveTile.h"

#include "ConnectionState.h"
#include "CoreFfi.h"
#include "ProfileModel.h"
#include "UI.h"
#include "Rx.h"

namespace winrt::YtFlowApp::implementation
{
    using namespace std::literals::chrono_literals;
    using namespace Windows::UI::Xaml;

    fire_and_forget HomePage::LoadRouteHint()
    {
        auto lifetime = get_strong();
        auto const version = ++m_hintVersion;
        RouteHint().Text(L"智能分流按配置中的规则处理新连接。预设配置没有匹配规则时走代理。");
        try
        {
            auto active = appData.LocalSettings().Values().TryLookup(L"YTFLOW_PROFILE_ID").try_as<uint32_t>();
            if (!active) co_return;
            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            bool geoip = false, hasRules = false;
            for (auto const &plugin : conn.GetPluginsByProfile(*active))
            {
                if (plugin.plugin != "rule-dispatcher" && plugin.plugin != "list-dispatcher") continue;
                auto settings = nlohmann::json::from_cbor(plugin.param);
                if (!settings.contains("source")) continue;
                auto const &source = settings.at("source");
                if (source.is_string()) hasRules = true;
                if (source == "ilvaite-geoip") geoip = true;
            }
            co_await resume_foreground(lifetime->Dispatcher());
            if (version != m_hintVersion) co_return;
            if (geoip)
                RouteHint().Text(L"已配置离线 GeoIP。智能分流按规则顺序匹配，默认中国大陆 IP 直连，其余走代理。");
            else if (!hasRules)
                RouteHint().Text(L"没有外部规则集。空白预设可直接选“大陆直连”。自定义规则按配置执行。");
        }
        catch (...) {} // Keep the generic explanation for nonstandard profiles.
    }

    void HomePage::OnNavigatedTo(Navigation::NavigationEventArgs const &)
    {
        LoadHome();
    }

    void HomePage::RetryHome_Click(IInspectable const &, RoutedEventArgs const &)
    {
        if (m_home.active && DisconnectedView().Visibility() == Visibility::Visible)
        {
            if (m_home.Pending()) return;
            StopRpc();
            m_home.view = PhoneUi::Home::View::Overview;
            RenderHome();
            SubscribeRefreshPluginStatus();
            return;
        }
        LoadHome();
    }

    void HomePage::StartupMessage(hstring const &message, bool retry)
    {
        StartupText().Text(message);
        RetryHome().Visibility(retry ? Visibility::Visible : Visibility::Collapsed);
        StartupView().Visibility(Visibility::Visible);
        ConnectingRing().IsActive(false);
        ConnectingView().Visibility(Visibility::Collapsed);
        ConnectedView().Visibility(Visibility::Collapsed);
        DisconnectedView().Visibility(Visibility::Collapsed);
    }

    fire_and_forget HomePage::CheckStartupDelay(uint64_t navigation)
    {
        auto weak = get_weak();
        auto dispatcher = Dispatcher();
        co_await resume_after(8s);
        co_await resume_foreground(dispatcher);
        if (auto self = weak.get(); self && navigation == self->m_navigation &&
            self->StartupView().Visibility() == Visibility::Visible)
            self->RetryHome().Visibility(Visibility::Visible);
    }

    void HomePage::RenderHome()
    {
        using View = PhoneUi::Home::View;
        const auto view = m_home.view;
        const bool overview = view == View::Overview;
        const bool pending = m_home.Pending();
        CommandText().Text(view == View::Stopping ? L"正在断开…" : L"正在连接…");
        CancelCommand().Visibility(view == View::Starting ? Visibility::Visible : Visibility::Collapsed);
        ConnectingView().Visibility(pending ? Visibility::Visible : Visibility::Collapsed);
        ConnectingRing().IsActive(pending);
        DisconnectedView().Visibility(view == View::Profiles ? Visibility::Visible : Visibility::Collapsed);
        ConnectedView().Visibility(overview ? Visibility::Visible : Visibility::Collapsed);
        StartupView().Visibility(Visibility::Collapsed);
        if (!overview)
        {
            if (!pending) ProfileHint().Text(L"选择配置以连接");
            IlvaiteTile::State(view);
            return;
        }

        // Only a successful plugin response can label the core as running.
        VpnState().Text(m_session.connected ? L"代理内核运行中" : L"正在打开概览…");
        CurrentProfileNameRun().Text(L"");
        auto settings = appData.LocalSettings().Values();
        if (auto id = settings.TryLookup(L"YTFLOW_PROFILE_ID").try_as<uint32_t>())
            for (auto const &p : m_profiles)
                if (p.Id() == *id)
                {
                    CurrentProfileNameRun().Text(p.Name());
                    break;
                }
        LoadRouteHint();
    }

    void HomePage::TryOpenCore()
    {
        // The list stays usable during a single optional local RPC attempt.
        if (!m_home.active || m_home.Pending() || m_pollTimer) return;
        if (appData.LocalSettings().Values().HasKey(L"YTFLOW_CORE_RPC_PORT"))
            SubscribeRefreshPluginStatus();
    }

    fire_and_forget HomePage::LoadHome()
    {
        auto lifetime = get_strong();
        auto dispatcher = Dispatcher();
        auto const navigation = ++m_navigation;
        hstring failure{L"无法打开本地配置库。请检查可用空间后重试。"};
        try
        {
            m_home.Leave();
            m_homeResume.unsubscribe();
            StartupMessage(L"正在打开本地配置库…", false);
            CheckStartupDelay(navigation);
            StopRpc();
            co_await EnsureDatabase();
            if (navigation != m_navigation) co_return;

            StartupText().Text(L"正在读取本地配置…");
            failure = L"无法读取本地配置。请重新读取。";
            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            auto profiles = conn.GetProfiles();
            co_await resume_foreground(dispatcher);
            if (navigation != m_navigation) co_return;
            if (profiles.empty())
            {
                // First run only. Existing installations do not call the VPN agent at startup.
                failure = L"无法读取系统 VPN 配置。请在设置中检查 Ilvaite Auto。";
                StartupText().Text(L"正在查找 Ilvaite Auto…");
                auto profile = co_await ConnectionState::GetInstalledVpnProfile();
                if (navigation != m_navigation) co_return;
                if (!profile)
                {
                    if (!Frame().Navigate(xaml_typename<FirstTimePage>()))
                        StartupMessage(failure, true);
                    co_return;
                }
                if (!Frame().Navigate(xaml_typename<NewProfilePage>(), box_value(true)))
                    StartupMessage(L"无法打开新建配置页面。", true);
                co_return;
            }
            std::vector<YtFlowApp::ProfileModel> models;
            models.reserve(profiles.size());
            for (auto const &profile : profiles) models.push_back(winrt::make<ProfileModel>(profile));
            m_profiles = single_threaded_observable_vector(std::move(models));
            Bindings->Update();
            m_home.Enter();
            RenderHome();
            m_homeResume = ObserveApplicationLeavingBackground().subscribe([weak = get_weak(), navigation](bool) {
                if (auto self = weak.get(); self && navigation == self->m_navigation)
                    self->TryOpenCore();
            });
            TryOpenCore();
            co_return;
        }
        catch (...) { NotifyException(L"加载首页"); }
        co_await resume_foreground(dispatcher);
        if (navigation == m_navigation)
        {
            m_home.Leave();
            m_homeResume.unsubscribe();
            StopRpc();
            StartupMessage(failure, true);
        }
    }
}
