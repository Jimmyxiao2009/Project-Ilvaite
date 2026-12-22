#include "pch.h"
#include "HomePage.h"
#include "LiveTile.h"

#include "ConnectionState.h"
#include "CoreFfi.h"
#include "ProfileModel.h"
#include "UI.h"
#include "WinrtScheduler.h"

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

    fire_and_forget HomePage::OnNavigatedTo(Navigation::NavigationEventArgs const & /* args */)
    {
        try
        {
            auto const navigation = ++m_navigation;
            static IAsyncAction loadDbTask = {nullptr};
            if (loadDbTask == nullptr)
            {
                loadDbTask = EnsureDatabase();
            }
            const auto lifetime{get_strong()};

            if (!ConnectionState::Instance.has_value())
            {
                // Ensure profile exists
                const auto &profile = co_await ConnectionState::GetInstalledVpnProfile();
                if (navigation != m_navigation) co_return;
                if (profile == nullptr)
                {
                    if (navigation != m_navigation || Frame() == nullptr || Frame().CurrentSourcePageType().Name != xaml_typename<YtFlowApp::HomePage>().Name) co_return;
                    Frame().Navigate(xaml_typename<FirstTimePage>());
                    co_return;
                }
                else
                {
                    ConnectionState::Instance.emplace(profile);
                }
            }
            if (loadDbTask.Status() != AsyncStatus::Completed)
            {
                co_await loadDbTask;
            }
            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            auto profiles = conn.GetProfiles();
            co_await resume_foreground(Dispatcher());
            if (navigation != m_navigation || Frame() == nullptr || Frame().CurrentSourcePageType().Name != xaml_typename<YtFlowApp::HomePage>().Name) co_return;
            std::vector<YtFlowApp::ProfileModel> profileModels;
            profileModels.reserve(profiles.size());
            std::transform(profiles.begin(), profiles.end(), std::back_inserter(profileModels),
                           [](auto const &p) { return winrt::make<ProfileModel>(p); });
            if (profileModels.empty() &&
                Frame().CurrentSourcePageType().Name == xaml_typename<YtFlowApp::HomePage>().Name)
            {
                Frame().Navigate(xaml_typename<NewProfilePage>(), box_value(true));
                co_return;
            }
            m_profiles = single_threaded_observable_vector(std::move(profileModels));
            m_connStatusChangeSubscription$.unsubscribe();
            m_connStatusChangeSubscription$ =
                ConnectionState::Instance->ConnectStatusChange$.observe_on(ObserveOnDispatcher())
                    .subscribe(
                        [lifetime, navigation, this](auto state) {
                            if (navigation != m_navigation) return;
                            try
                            {
                                auto const localSettings = appData.LocalSettings().Values();
                                auto const coreError =
                                    localSettings.TryLookup(YTFLOW_CORE_ERROR_LOAD).try_as<hstring>();
                                if (coreError.has_value())
                                {
                                    localSettings.Remove(YTFLOW_CORE_ERROR_LOAD);
                                    NotifyUser(hstring{std::format(L"代理内核启动失败。{}", *coreError)},
                                               L"内核错误");
                                }
                                IlvaiteTile::State(state);
                                switch (state)
                                {
                                case VpnManagementConnectionStatus::Disconnected:
                                    StopRpc();
                                    VisualStateManager::GoToState(*lifetime, L"Disconnected", true);

                                    break;
                                case VpnManagementConnectionStatus::Disconnecting:
                                    StopRpc();
                                    VisualStateManager::GoToState(*lifetime, L"Disconnecting", true);
                                    break;
                                case VpnManagementConnectionStatus::Connected:
                                    lifetime->SubscribeRefreshPluginStatus();
                                    lifetime->LoadRouteHint();
                                    lifetime->CurrentProfileNameRun().Text([&] {
                                        if (auto id{localSettings.TryLookup(L"YTFLOW_PROFILE_ID").try_as<uint32_t>()};
                                            id.has_value())
                                        {
                                            for (auto const p : lifetime->m_profiles)
                                            {
                                                if (p.Id() == *id)
                                                {
                                                    return p.Name();
                                                }
                                            }
                                        }
                                        return hstring{};
                                    }());
                                    VisualStateManager::GoToState(*lifetime, L"Connected", true);
                                    break;
                                case VpnManagementConnectionStatus::Connecting:
                                    StopRpc();
                                    VisualStateManager::GoToState(*lifetime, L"Connecting", true);
                                    break;
                                }
                            }
                            catch (...)
                            {
                                NotifyException(L"HomePage ConnectStatusChange subscribe");
                            }
                        },
                        [](auto ex) {
                            try
                            {
                                if (ex)
                                {
                                    std::rethrow_exception(ex);
                                }
                            }
                            catch (...)
                            {
                                NotifyException(L"HomePage ConnectStatusChange subscribe error");
                            }
                        });
            Bindings->Update();
        }
        catch (...)
        {
            NotifyException(L"HomePage NavigatedTo");
        }
    }

}
