#include "pch.h"
#include "HomePage.h"
#if __has_include("HomePage.g.cpp")
#include "HomePage.g.cpp"
#endif

#include <winrt/Windows.Storage.Pickers.h>

using namespace concurrency;

#include "ConnectionState.h"
#include "CoreFfi.h"
#include "EditProfilePage.h"
#include "HomeProfileControl.h"
#include "ProfileModel.h"
#include "UI.h"

using namespace winrt;
using namespace Windows::UI::Xaml;
using namespace Controls;

namespace winrt::YtFlowApp::implementation
{
    HomePage::HomePage()
    {
        InitializeComponent();
    }

    void HomePage::OnNavigatedFrom(Navigation::NavigationEventArgs const & /* args */)
    {
        ++m_navigation;
        m_home.Leave();
        m_homeResume.unsubscribe();
        StopRpc();
    }

    IAsyncAction HomePage::EnsureDatabase()
    {
        if (FfiDbInstance != nullptr)
        {
            co_return;
        }

        const auto localFolder = appData.LocalFolder();
        const auto dbFolder =
            co_await localFolder.CreateFolderAsync(L"db", Windows::Storage::CreationCollisionOption::OpenIfExists);
        hstring const dbPath = dbFolder.Path() + L"\\main.db";
        appData.LocalSettings().Values().Insert(L"YTFLOW_DB_PATH", box_value(dbPath));

        if (FfiDbInstance == nullptr) FfiDbInstance = FfiDb::Open(dbPath);
    }

    HomePage::RequestSender HomePage::MakeRequestSender(uint32_t pluginId)
    {
        return [weak = get_weak(), epoch = m_session.generation, pluginId](std::string_view func, std::vector<uint8_t> param) {
            return [](auto weak, auto epoch, auto id, std::string func, auto param) -> task<std::vector<uint8_t>> {
                auto self = weak.get();
                if (!self) throw hresult_canceled();
                auto dispatcher = self->Dispatcher();
                co_await resume_foreground(dispatcher);
                if (self->m_session.generation != epoch || !self->m_session.connected) throw hresult_canceled();
                auto rpc = self->m_rpc;
                if (!rpc || rpc->Closed()) throw hresult_canceled();
                self->m_session.BeginCommand();
                std::exception_ptr error;
                std::vector<uint8_t> ret;
                try { ret = co_await rpc->SendRequestToPlugin(id, func, std::move(param)); }
                catch (...) { error = std::current_exception(); }
                co_await resume_foreground(dispatcher);
                if (self->m_session.generation != epoch) throw hresult_canceled();
                --self->m_session.commands;
                if (rpc->Closed())
                {
                    self->ResetRpc();
                    self->VpnState().Text(L"正在恢复控制连接…");
                    throw hresult_canceled();
                }
                // A missing acknowledgement may still mean the command took effect.
                // Ask for the full authoritative widget on the next valid snapshot.
                self->m_hashes->erase(id);
                if (!self->m_session.Busy()) self->PollRpc();
                if (error) std::rethrow_exception(error);
                co_return ret;
            }(weak, epoch, pluginId, std::string(func), std::move(param));
        };
    }

    Collections::IObservableVector<YtFlowApp::ProfileModel> HomePage::Profiles() const
    {
        return m_profiles;
    }

    void HomePage::OnConnectRequested(Windows::Foundation::IInspectable const & /* sender */,
                                      YtFlowApp::HomeProfileControl const &control)
    {
        try
        {
            ManageVpn(get_self<ProfileModel>(get_self<HomeProfileControl>(control)->Profile())->Id());
        }
        catch (...)
        {
            NotifyException(L"Connect request");
        }
    }
    void HomePage::OnEditRequested(Windows::Foundation::IInspectable const & /* sender */,
                                   YtFlowApp::HomeProfileControl const &control)
    {
        Frame().Navigate(xaml_typename<YtFlowApp::EditProfilePage>(), get_self<HomeProfileControl>(control)->Profile(),
                         Media::Animation::DrillInNavigationTransitionInfo{});
    }
    fire_and_forget HomePage::OnExportRequested(IInspectable const &, YtFlowApp::HomeProfileControl const &control)
    {
        try
        {
            auto const lifetime{get_strong()};

            auto const profile = get_self<ProfileModel>(get_self<HomeProfileControl>(control)->Profile());
            static Windows::Storage::Pickers::FileSavePicker picker = nullptr;
            if (picker == nullptr)
            {
                picker = Windows::Storage::Pickers::FileSavePicker();
                picker.SuggestedStartLocation(Windows::Storage::Pickers::PickerLocationId::Downloads);
                picker.FileTypeChoices().Insert(L"YtFlow TOML Profile", single_threaded_vector<hstring>({L".toml"}));
            }
            picker.SuggestedFileName(profile->Name() + L".ytp");
            auto const file = co_await picker.PickSaveFileAsync();
            if (file == nullptr)
            {
                co_return;
            }
            auto const profileId = profile->Id();

            co_await resume_background();
            auto conn{FfiDbInstance.Connect()};
            auto const data{conn.ExportProfileToml(profileId)};
            Windows::Storage::CachedFileManager::DeferUpdates(file);
            co_await Windows::Storage::FileIO::WriteBytesAsync(
                file, array_view<uint8_t const>(reinterpret_cast<uint8_t const *>(data.data()),
                                                static_cast<uint32_t>(data.size())));
            co_await Windows::Storage::CachedFileManager::CompleteUpdatesAsync(file); // TODO: sync result

            co_await resume_foreground(lifetime->Dispatcher());
            NotifyUser(L"Profile exported successfully. Make sure sensitive information inside is removed before "
                       L"sharing this profile.",
                       L"Export Profile");
        }
        catch (...)
        {
            NotifyException(L"Exporting profile");
        }
    }
    fire_and_forget HomePage::OnDeleteRequested(Windows::Foundation::IInspectable const & /* sender */,
                                                YtFlowApp::HomeProfileControl const &control)
    {
        static bool deleting = false;
        try
        {
            if (std::exchange(deleting, true))
            {
                co_return;
            }
            auto const lifetime{get_strong()};
            auto const profile = get_self<HomeProfileControl>(control)->Profile();
            ConfirmProfileDeleteDialog().Content(profile);
            if (std::exchange(isDialogShown, true))
            {
                deleting = false;
                co_return;
            }
            auto const ret{co_await ConfirmProfileDeleteDialog().ShowAsync()};
            isDialogShown = false;
            if (ret != ContentDialogResult::Primary)
            {
                deleting = false;
                co_return;
            }
            co_await resume_background();
            auto conn{FfiDbInstance.Connect()};
            conn.DeleteProfile(profile.Id());
            co_await resume_foreground(Dispatcher());
            deleting = false;
            ConfirmProfileDeleteDialog().Content(nullptr);
            uint32_t index;
            if (!m_profiles.IndexOf(profile, index))
            {
                co_return;
            }
            m_profiles.RemoveAt(index);
        }
        catch (...)
        {
            NotifyException(L"Deleting profile");
        }
        co_await resume_foreground(Dispatcher());
        deleting = false;
    }
    fire_and_forget HomePage::ManageVpn(std::optional<uint32_t> profileId)
    {
        if (!m_home.active || m_home.Pending()) co_return;
        auto lifetime = get_strong();
        auto const operation = m_home.Begin(profileId.has_value());
        auto const navigation = m_navigation;
        StopRpc();
        RenderHome();
        bool success = false;
        hstring error;
        try
        {
            auto profile = co_await ConnectionState::GetInstalledVpnProfile();
            if (operation != m_home.operation) co_return;
            if (navigation != m_navigation)
            {
                m_home.Cancel();
                if (m_home.active) RenderHome();
                co_return;
            }
            if (!profile)
            {
                m_home.Cancel();
                if (m_home.active)
                {
                    RenderHome();
                    Frame().Navigate(xaml_typename<FirstTimePage>());
                }
                co_return;
            }
            auto settings = appData.LocalSettings().Values();
            if (profileId)
            {
                settings.TryRemove(YTFLOW_CORE_ERROR_LOAD);
                settings.Insert(L"YTFLOW_PROFILE_ID", box_value(*profileId));
                m_vpnTask = ConnectionState::Agent().ConnectProfileAsync(profile);
            }
            else m_vpnTask = ConnectionState::Agent().DisconnectProfileAsync(profile);
            auto task = m_vpnTask;
            auto result = co_await task;
            if (operation != m_home.operation) co_return;
            success = result == VpnManagementErrorStatus::Ok;
            if (!success)
            {
                error = hstring{std::format(L"系统返回错误码 {}。请在系统 VPN 设置中检查 Ilvaite Auto。",
                                             static_cast<int32_t>(result))};
                if (profileId)
                {
                    if (auto detail = settings.TryLookup(YTFLOW_CORE_ERROR_LOAD).try_as<hstring>())
                    {
                        error = *detail;
                        settings.Remove(YTFLOW_CORE_ERROR_LOAD);
                    }
                }
            }
        }
        catch (...)
        {
            error = L"无法完成操作。请在系统 VPN 设置中检查 Ilvaite Auto。";
        }
        if (operation != m_home.operation) co_return;
        m_vpnTask = nullptr;
        if (!m_home.Finish(operation, success)) co_return;
        RenderHome();
        if (m_home.view == PhoneUi::Home::View::Overview) SubscribeRefreshPluginStatus();
        else if (!success) TryOpenCore();
        if (!success && navigation == m_navigation)
            NotifyUser(error, profileId ? L"连接失败" : L"断开失败");
    }

    void HomePage::ConnectCancelButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        if (m_home.view != PhoneUi::Home::View::Starting) return;
        m_home.Cancel();
        auto task = std::exchange(m_vpnTask, nullptr);
        if (task)
        {
            try { task.Cancel(); } catch (...) {}
        }
        RenderHome();
        TryOpenCore();
    }

    void HomePage::DisconnectButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        ManageVpn(std::nullopt);
    }
    void HomePage::OpenNodes_Click(IInspectable const &, RoutedEventArgs const &)
    {
        Frame().Navigate(xaml_typename<YtFlowApp::LibraryPage>());
    }

    void HomePage::CreateProfileButton_Click(IInspectable const & /* sender */, RoutedEventArgs const & /* e */)
    {
        Frame().Navigate(xaml_typename<NewProfilePage>());
    }
    fire_and_forget HomePage::ImportProfileButton_Click(Windows::Foundation::IInspectable const &sender,
                                                        Windows::UI::Xaml::RoutedEventArgs const &e)
    {
        auto const lifetime{get_strong()};
        try
        {
            static Windows::Storage::Pickers::FileOpenPicker picker = nullptr;
            if (picker == nullptr)
            {
                picker = Windows::Storage::Pickers::FileOpenPicker();
                picker.SuggestedStartLocation(Windows::Storage::Pickers::PickerLocationId::Downloads);
                picker.FileTypeFilter().Append(L".toml");
            }
            auto const file = co_await picker.PickSingleFileAsync();
            if (file == nullptr)
            {
                co_return;
            }
            auto const data = co_await Windows::Storage::FileIO::ReadBufferAsync(file);

            co_await resume_background();
            FfiParsedTomlProfile profile;
            try
            {
                auto conn{FfiDbInstance.Connect()};
                profile = conn.ParseProfileToml(data.data(), data.Length());
            }
            catch (FfiException const &e)
            {
                NotifyUser(to_hstring(e.what()), L"Invalid Profile");
                co_return;
            }

            co_await resume_foreground(lifetime->Dispatcher());
            if (std::exchange(isDialogShown, true))
            {
                co_return;
            }
            ConfirmProfileImportDialogPluginCountText().Text(to_hstring(profile.plugins.size()));
            ConfirmProfileImportDialogProfileNameText().Text(to_hstring(profile.name.value_or("Unnamed Profile")));
            auto const ret = co_await ConfirmProfileImportDialog().ShowAsync();
            isDialogShown = false;
            if (ret != ContentDialogResult::Primary)
            {
                co_return;
            }

            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            auto const existingProfiles = conn.GetProfiles();
            auto const baseProfileName = std::move(profile.name).value_or("Unnamed Profile");
            auto newProfileName = baseProfileName;
            auto newProfileSuffix = 0;

            using std::ranges::find_if;
            while (find_if(existingProfiles, [&](auto const &p) { return p.name == newProfileName; }) !=
                   existingProfiles.end())
            {
                newProfileName = baseProfileName + " " + std::to_string(++newProfileSuffix);
            }

            auto locale = profile.locale.value_or("en-US");
            auto const newProfileId = conn.CreateProfile(newProfileName.c_str(), locale.c_str());
            for (auto &&plugin : profile.plugins)
            {
                auto const pluginId = conn.CreatePlugin(
                    newProfileId, plugin.plugin.name.c_str(), plugin.plugin.desc.c_str(), plugin.plugin.plugin.c_str(),
                    plugin.plugin.plugin_version, plugin.plugin.param.data(), plugin.plugin.param.size());
                if (plugin.is_entry)
                {
                    conn.SetPluginAsEntry(pluginId, newProfileId);
                }
            }

            co_await resume_foreground(lifetime->Dispatcher());
            m_profiles.Append(make<ProfileModel>(FfiProfile{
                .id = newProfileId,
                .name = std::move(newProfileName),
                .locale = std::move(locale),
            }));
        }
        catch (...)
        {
            NotifyException(L"Importing profile");
        }
    }
}
