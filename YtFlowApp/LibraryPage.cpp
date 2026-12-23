#include "pch.h"
#include "LibraryPage.h"
#if __has_include("LibraryPage.g.cpp")
#include "LibraryPage.g.cpp"
#endif

#include "winrt\Windows.Web.Http.Headers.h"
#include <ranges>
#include "winrt\Windows.Web.Http.Filters.h"

#include "CoreFfi.h"
#include "CoreProxy.h"
#include "CoreSubscription.h"
#include "EditProxyPageParam.h"
#include "ProxyGroupModel.h"
#include "ProxyModel.h"
#include "StringUtil.h"
#include "UI.h"

using namespace std::string_view_literals;
using namespace winrt;
using namespace Windows::UI::Xaml;
using namespace Controls;

namespace winrt::YtFlowApp::implementation
{
    using Windows::Foundation::IInspectable;

    static hstring SubscriptionCompatibilityKey(FfiProxyGroup const &group)
    {
        return hstring{L"Ilvaite.AnyTlsCompatibility.v1."} + to_hstring(group.id) +
            L"." + to_hstring(group.created_at);
    }

    LibraryPage::LibraryPage()
    {
        // Xaml objects should not call InitializeComponent during construction.
        // See https://github.com/microsoft/cppwinrt/tree/master/nuget#initializecomponent

        LoadModel();
    }

    Windows::UI::Xaml::DependencyProperty LibraryPage::ProxyGroupProxySelectedCountProperty()
    {
        return m_proxyGroupProxySelectedCountProperty;
    }

    Windows::UI::Xaml::DependencyProperty LibraryPage::IsProxyGroupLockedProperty()
    {
        return m_isProxyGroupLockedProperty;
    }

    bool LibraryPage::IsProxyGroupProxyShareEnabled(uint32_t proxySelectedCount) noexcept
    {
        return proxySelectedCount > 0;
    }

    bool LibraryPage::IsProxyGroupProxyEditEnabled(uint32_t proxySelectedCount) noexcept
    {
        return proxySelectedCount == 1;
    }

    bool LibraryPage::IsProxyGroupProxyAddEnabled(bool isSubscription, bool isProxyGroupLocked) noexcept
    {
        return !(isSubscription && isProxyGroupLocked);
    }

    bool LibraryPage::IsProxyGroupProxyDeleteEnabled(bool isSubscription, bool isProxyGroupLocked,
                                                     uint32_t proxySelectedCount)
    {
        return !(isSubscription && isProxyGroupLocked) && proxySelectedCount > 0;
    }

    fire_and_forget LibraryPage::LoadModel()
    {
        try
        {
            auto lifetime{get_strong()};
            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            auto const proxyGroups = conn.GetProxyGroups();
            std::vector<YtFlowApp::ProxyGroupModel> proxyGroupModels;
            std::vector<std::pair<ProxyGroupModel *, FfiProxyGroupSubscription>> subscriptionInfoToAttach;
            proxyGroupModels.reserve(proxyGroups.size());
            subscriptionInfoToAttach.reserve(proxyGroups.size());
            std::transform(proxyGroups.begin(), proxyGroups.end(), std::back_inserter(proxyGroupModels),
                           [&conn, &subscriptionInfoToAttach](auto const &group) {
                               auto ret = make<ProxyGroupModel>(group);
                               if (group.type == "subscription")
                               {
                                   subscriptionInfoToAttach.emplace_back(
                                       std::make_pair(get_self<ProxyGroupModel>(ret),
                                                      conn.GetProxySubscriptionByProxyGroup(group.id)));
                               }
                               return ret;
                           });
            co_await resume_foreground(Dispatcher());
            for (auto &&[model, subscriptionInfo] : subscriptionInfoToAttach)
            {
                model->AttachSubscriptionInfo(subscriptionInfo);
            }
            auto observableProxyGroups = single_threaded_observable_vector(std::move(proxyGroupModels));
            observableProxyGroups.VectorChanged([weak = lifetime->get_weak()](auto const &, auto const &) {
                if (auto const self = weak.get())
                {
                    self->PopulateProxyGroupItemsForMenu();
                }
            });
            m_model->ProxyGroups(std::move(observableProxyGroups));
            lifetime->PopulateProxyGroupItemsForMenu();
        }
        catch (...)
        {
            NotifyException(L"Loading Library page");
        }
    }

    YtFlowApp::AssetModel LibraryPage::Model() const
    {
        return *m_model;
    }

    void LibraryPage::OnNavigatingFrom(Navigation::NavigatingCancelEventArgs const &args)
    {
        if (args.Cancel())
        {
            return;
        }
        if (args.NavigationMode() == Navigation::NavigationMode::Back && isDetailedViewShown)
        {
            VisualStateManager::GoToState(*this, L"DisplayAssetView", true);
            args.Cancel(true);
            isDetailedViewShown = false;
        }
    }

    void LibraryPage::Page_Loaded(IInspectable const &, RoutedEventArgs const &)
    {
        // Required navigation cache: Loaded fires again on every visit.
        if (m_watchingUpdates) return;
        m_watchingUpdates = true;
        ProxySubscriptionUpdatesRunning$.get_observable()
            .scan(std::make_pair(0, 0),
                  [](auto prev, int curr) { return std::make_pair(prev.second, prev.second + curr); })
            .filter([](auto change) { return change.first == 0 || change.second == 0; })
            .subscribe([weak{get_weak()}](auto change) {
                if (auto const self = weak.get())
                {
                    if (change.first == 0)
                    {
                        self->SyncSubscriptionButtonRunStoryboard().Begin();
                    }
                    else
                    {
                        self->SyncSubscriptionButtonRunStoryboard().Stop();
                    }
                }
            });
    }

    fire_and_forget LibraryPage::ProxyGroupItemDelete_Click(IInspectable const &sender, RoutedEventArgs const &e)
    {
        try
        {
            auto const item = sender.as<FrameworkElement>().DataContext().try_as<ProxyGroupModel>();
            if (item == nullptr)
            {
                co_return;
            }

            if (std::exchange(isDialogShown, true))
            {
                co_return;
            }
            auto const lifetime = get_strong();
            ProxyGroupDeleteDialog().Content(*item);
            auto const dialogResult = co_await ProxyGroupDeleteDialog().ShowAsync();
            lifetime->isDialogShown = false;
            if (dialogResult != ContentDialogResult::Primary)
            {
                co_return;
            }

            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            conn.DeleteProxyGroup(item->Id());
            co_await resume_foreground(lifetime->Dispatcher());

            auto const collection = lifetime->m_model->ProxyGroups();
            uint32_t index{0};
            if (!collection.IndexOf(*item, index))
            {
                co_return;
            }
            collection.RemoveAt(index);
        }
        catch (...)
        {
            NotifyException(L"Deleting");
        }
    }
    void LibraryPage::ProxyGroupItemRename_Click(IInspectable const &sender, RoutedEventArgs const &)
    {
        auto const item = sender.as<FrameworkElement>().DataContext().try_as<ProxyGroupModel>();
        if (item == nullptr)
        {
            return;
        }
        RenameProxyGroupItem(*item);
    }
    fire_and_forget LibraryPage::RenameProxyGroupItem(YtFlowApp::ProxyGroupModel const &model)
    {
        try
        {
            if (std::exchange(isDialogShown, true))
            {
                co_return;
            }
            auto const lifetime = get_strong();
            auto item = model.as<ProxyGroupModel>();

            ProxyGroupRenameDialogText().Text(item->Name());
            auto const dialogResult = co_await ProxyGroupRenameDialog().ShowAsync();
            lifetime->isDialogShown = false;
            if (dialogResult != ContentDialogResult::Primary)
            {
                co_return;
            }
            auto const newNameW = ProxyGroupRenameDialogText().Text();
            auto const newName = to_string(newNameW);

            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            conn.RenameProxyGroup(item->Id(), newName.c_str());
            co_await resume_foreground(lifetime->Dispatcher());

            item->Name(newNameW);
        }
        catch (...)
        {
            NotifyException(L"Renaming");
        }
    }

    fire_and_forget LibraryPage::CreateProxyGroupButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        try
        {
            auto const lifetime = get_strong();

            auto const newGroupName = winrt::to_string(hstring{L"节点组 "}) + std::to_string(m_model->ProxyGroups().Size() + 1);
            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            auto const newGroupId = conn.CreateProxyGroup(newGroupName.c_str(), "manual");
            auto newGroup = conn.GetProxyGroupById(newGroupId);
            co_await resume_foreground(lifetime->Dispatcher());

            auto newGroupModel = make<ProxyGroupModel>(std::move(newGroup));
            m_model->ProxyGroups().Append(newGroupModel);
            RenameProxyGroupItem(std::move(newGroupModel));
        }
        catch (...)
        {
            NotifyException(L"Creating");
        }
    }

    Windows::Web::Http::HttpClient LibraryPage::GetHttpClientForSubscription()
    {
        static Windows::Web::Http::HttpClient client{nullptr};
        if (client == nullptr)
        {
            client = Windows::Web::Http::HttpClient();
            client.DefaultRequestHeaders().UserAgent().Clear();
            client.DefaultRequestHeaders().UserAgent().ParseAdd(L"Ilvaite/2.0.0.8 SubscriptionUpdater/2.0.0.8");
        }
        return client;
    }
    static nlohmann::json ResolveClashDependencies(std::string const &parent, std::string const &source,
                                                    nlohmann::json const &bodies)
    {
        try
        {
            auto const request = nlohmann::json::to_cbor(nlohmann::json::array({parent, source, bodies}));
            return unwrap_ffi_buffer<nlohmann::json>(
                ytflow_core::ytflow_app_subscription_providers(request.data(), request.size()));
        }
        catch (FfiException const &)
        {
            throw hresult_invalid_argument(L"订阅引用的节点或规则集无法使用。请检查 HTTPS 来源、节点格式和规则类型。");
        }
    }

    IAsyncAction LibraryPage::DownloadSubscriptionProxies(Windows::Web::Http::HttpClient client, Uri uri,
                                                          char const *formatInput,
                                                          std::shared_ptr<SubscriptionDownloadDecodeResult> result)
    {
        auto format = formatInput;

        using namespace Windows::Web::Http;
        auto res = co_await client.GetAsync(uri);
        if (res.StatusCode() == HttpStatusCode::NotAcceptable)
        {
            // Some subscription services select Base64 links by User-Agent.
            // Keep the original request for existing providers, and retry only 406.
            HttpRequestMessage request{HttpMethod::Get(), uri};
            request.Headers().UserAgent().ParseAdd(L"Ilvaite/1.0 (v2rayN compatible)");
            res = co_await client.SendRequestAsync(request);
        }
        if (!res.IsSuccessStatusCode())
        {
            throw hresult_error(E_FAIL, L"下载订阅失败，HTTP " + to_hstring(static_cast<int32_t>(res.StatusCode())));
        }
        auto const userinfoHeader = res.Headers().TryLookup(L"subscription-userinfo");
        DecodedSubscriptionUserInfo userinfo{};
        if (userinfoHeader.has_value())
        {
            userinfo = DecodeSubscriptionUserInfoFromResponseHeaderValue(to_string(*userinfoHeader));
        }

        auto const body = co_await res.Content().ReadAsStringAsync();
        co_await resume_background();
        auto const resStr = to_string(body);
        std::string resolved;
        if ((!format || std::string_view(format) == "clash") &&
            (resStr.find("proxy-providers") != std::string::npos || resStr.find("rule-providers") != std::string::npos))
        {
            using namespace Windows::Web::Http::Filters;
            using namespace Windows::Storage::Streams;
            auto const parent = to_string(uri.AbsoluteUri());
            auto const plan = ResolveClashDependencies(parent, resStr, nullptr).get<std::vector<std::string>>();
            if (!plan.empty())
            {
                HttpBaseProtocolFilter filter;
                filter.AllowAutoRedirect(false);
                filter.AllowUI(false);
                filter.CookieUsageBehavior(HttpCookieUsageBehavior::NoCookies);
                filter.CacheControl().ReadBehavior(HttpCacheReadBehavior::MostRecent);
                HttpClient dependencyClient{filter};
                std::vector<std::string> bodies;
                size_t remaining = 4u * 1024u * 1024u - resStr.size();
                for (auto const &address : plan)
                {
                    auto const response = co_await dependencyClient.GetAsync(
                        Uri{to_hstring(address)}, HttpCompletionOption::ResponseHeadersRead);
                    if (response.StatusCode() != HttpStatusCode::Ok)
                        throw hresult_error(E_FAIL, L"下载订阅依赖失败，HTTP " +
                            to_hstring(static_cast<int32_t>(response.StatusCode())));
                    auto const stream = co_await response.Content().ReadAsInputStreamAsync();
                    Windows::Storage::Streams::Buffer buffer{32768};
                    std::string data;
                    for (;;)
                    {
                        auto const part = co_await stream.ReadAsync(buffer, buffer.Capacity(), InputStreamOptions::Partial);
                        if (part.Length() == 0) break;
                        if (part.Length() > remaining)
                            throw hresult_invalid_argument(L"订阅和引用资源总计超过 4 MiB。");
                        remaining -= part.Length();
                        data.append(reinterpret_cast<char const *>(part.data()), part.Length());
                    }
                    stream.Close();
                    bodies.push_back(std::move(data));
                }
                co_await resume_background();
                resolved = ResolveClashDependencies(parent, resStr, bodies).get<std::string>();
            }
        }
        uint32_t skipped{};
        auto proxies = DecodeSubscriptionProxies(resolved.empty() ? resStr : resolved, format, skipped, true,
            resolved.empty() ? std::string_view{} : std::string_view{resStr});
        if (formatInput && skipped)
            throw hresult_invalid_argument(hstring{L"有 "} + to_hstring(skipped) + L" 个节点无法解析，已保留原列表。");
        if (!proxies.has_value() || format == nullptr)
        {
            throw hresult_invalid_argument(L"订阅中没有可用节点。");
        }
        *result = SubscriptionDownloadDecodeResult{.proxies = std::move(proxies).value(),
                                                   .format = format,
                                                   .userinfo = std::move(userinfo),
                                                   .expiresAt = nullptr, .skipped = skipped};
        if (result->userinfo.expires_at.has_value())
        {
            result->expiresAt = result->userinfo.expires_at->c_str();
        }
    }
    fire_and_forget LibraryPage::CreateSubscriptionButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        try
        {
            auto const lifetime = get_strong();
            ProxyGroupAddSubscriptionError().Text(L"");
            ProxyGroupAddSubscriptionError().Visibility(Visibility::Collapsed);
            auto const client = GetHttpClientForSubscription();
            while (co_await ProxyGroupAddSubscriptionDialog().ShowAsync() == ContentDialogResult::Primary)
            {
                auto const url = ProxyGroupAddSubscriptionUrlText().Text();
                std::optional<hstring> errMsg = std::nullopt;
                lifetime->ProxySubscriptionUpdatesRunning$.get_subscriber().on_next(1);

                try
                {
                    Uri const uri{url};
                    auto const res = std::make_shared<SubscriptionDownloadDecodeResult>();
                    co_await DownloadSubscriptionProxies(client, uri, nullptr, res);

                    co_await resume_background();
                    auto conn = FfiDbInstance.Connect();
                    auto const newGroupId = conn.CreateProxySubscriptionGroup(to_string(uri.Host()).c_str(),
                                                                              res->format, to_string(url).c_str());
                    conn.BatchUpdateProxyInGroup(newGroupId, res->proxies.data(), res->proxies.size());
                    conn.UpdateProxySubscriptionRetrievedByProxyGroup(newGroupId, res->userinfo.upload_bytes_used,
                                                                      res->userinfo.download_bytes_used,
                                                                      res->userinfo.bytes_total, res->expiresAt);
                    auto const newGroupInfo = conn.GetProxyGroupById(newGroupId);
                    auto const newGroupModel = make<ProxyGroupModel>(newGroupInfo);
                    co_await resume_foreground(lifetime->Dispatcher());
                    get_self<ProxyGroupModel>(newGroupModel)
                        ->AttachSubscriptionInfo(conn.GetProxySubscriptionByProxyGroup(newGroupId));
                    m_model->ProxyGroups().Append(newGroupModel);
                    try
                    {
                        auto values = Windows::Storage::ApplicationData::Current().LocalSettings().Values();
                        auto key = SubscriptionCompatibilityKey(newGroupInfo);
                        values.TryRemove(key);
                        if (AllowAnyTlsCompatibility().IsChecked().Value())
                            values.Insert(key, box_value(hstring{L"allow"}));
                    }
                    catch (...)
                    {
                        NotifyUser(L"订阅已导入，TLS 兼容性设置未保存。请在订阅菜单中重新设置。", L"订阅导入");
                    }
                    if (OfferBatchReview().IsChecked().Value())
                    {
                        try
                        {
                            Windows::Storage::ApplicationData::Current().LocalSettings().Values().Insert(
                                hstring{L"Ilvaite.OfferReview.v1."} + to_hstring(newGroupId), box_value(true));
                        }
                        catch (...)
                        {
                            NotifyUser(L"订阅已导入，但未保存提示选项。分组测速后仍可在诊断中批量核对证书。", L"订阅导入");
                        }
                    }
                    if (res->skipped || std::string_view(res->format) == "clash")
                        NotifyUser(hstring{L"已跳过 "} + to_hstring(res->skipped) +
                            L" 个不支持或无效的节点。可在重连后到路由页选择兼容的订阅规则。代理出口使用当前节点。暂不应用订阅 DNS 和远程提供方。", L"订阅导入");
                }
                catch (hresult_error const &hr)
                {
                    errMsg = {hr.message()};
                }
                co_await resume_foreground(lifetime->Dispatcher());
                lifetime->ProxySubscriptionUpdatesRunning$.get_subscriber().on_next(-1);
                if (errMsg.has_value())
                {
                    ProxyGroupAddSubscriptionError().Text(*errMsg);
                    ProxyGroupAddSubscriptionError().Visibility(Visibility::Visible);
                }
                else
                {
                    break;
                }
            }
            ProxyGroupAddSubscriptionUrlText().Text(L"");
            OfferBatchReview().IsChecked(false);
            AllowAnyTlsCompatibility().IsChecked(true);
        }
        catch (...)
        {
            NotifyException(L"导入订阅");
        }
    }

    fire_and_forget LibraryPage::SubscriptionCompatibility_Click(IInspectable const &, RoutedEventArgs const &)
    {
        auto lifetime = get_strong();
        if (isDialogShown) co_return;
        auto group = m_model->CurrentProxyGroupModel();
        if (!group || !group.IsSubscription()) co_return;
        try
        {
            auto conn = FfiDbInstance.Connect();
            auto const info = conn.GetProxyGroupById(group.Id());
            if (info.type != "subscription") co_return;
            auto const key = SubscriptionCompatibilityKey(info);
            auto values = Windows::Storage::ApplicationData::Current().LocalSettings().Values();
            auto const enabled = values.HasKey(key) &&
                unbox_value_or<hstring>(values.Lookup(key), hstring{}) == L"allow";
            ContentDialog dialog;
            TextBlock body;
            body.TextWrapping(TextWrapping::Wrap);
            body.Text(enabled
                ? L"禁用该订阅的 AnyTLS 证书兼容策略，恢复严格验证。请断开 VPN 后重新连接，以关闭已建立的连接。"
                : L"仅允许本订阅明确声明 skip-cert-verify 或 insecure 的 AnyTLS 节点跳过代理服务器证书验证。服务器身份将无法验证，可能遭遇中间人攻击并泄露代理凭据。目标网站 HTTPS 不受影响。手动绑定的证书仍优先。仅在信任该订阅并了解风险时开启。");
            dialog.Title(box_value(hstring{L"订阅 TLS 兼容性"}));
            dialog.Content(body);
            dialog.PrimaryButtonText(enabled ? L"恢复严格验证" : L"了解风险并允许");
            dialog.SecondaryButtonText(L"取消");
            isDialogShown = true;
            auto const answer = co_await dialog.ShowAsync();
            isDialogShown = false;
            if (answer != ContentDialogResult::Primary) co_return;
            // The group may have been removed/recreated while the dialog was open.
            auto current = conn.GetProxyGroupById(group.Id());
            if (current.type != "subscription" || SubscriptionCompatibilityKey(current) != key)
                co_return;
            if (enabled) values.TryRemove(key);
            else values.Insert(key, box_value(hstring{L"allow"}));
            UpdateSubscriptionCompatibilityStatus();
            NotifyUser(L"已保存订阅 TLS 策略。请断开并重新连接 VPN 后测速或选择节点。", L"订阅 TLS 兼容性");
        }
        catch (...)
        {
            isDialogShown = false;
            NotifyException(L"订阅 TLS 兼容性");
        }
    }

    void LibraryPage::UpdateSubscriptionCompatibilityStatus()
    {
        try
        {
            auto const group = m_model->CurrentProxyGroupModel();
            auto const isSubscription = group && group.IsSubscription();
            SubscriptionCompatibilityPanel().Visibility(isSubscription
                ? Visibility::Visible
                : Visibility::Collapsed);
            if (!isSubscription) return;
            auto conn = FfiDbInstance.Connect();
            auto const info = conn.GetProxyGroupById(group.Id());
            auto const key = SubscriptionCompatibilityKey(info);
            auto const values = Windows::Storage::ApplicationData::Current().LocalSettings().Values();
            auto const enabled = values.HasKey(key) &&
                unbox_value_or<hstring>(values.Lookup(key), hstring{}) == L"allow";
            SubscriptionCompatibilityStatus().Text(enabled
                ? L"TLS 兼容性：已允许订阅明确声明跳过验证的 AnyTLS 节点。"
                : L"TLS 兼容性：关闭，AnyTLS 使用严格证书验证。");
        }
        catch (...)
        {
            SubscriptionCompatibilityStatus().Text(L"无法读取订阅 TLS 兼容性状态。");
        }
    }

    void LibraryPage::SyncSubscriptionButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        UpdateSubscription(std::nullopt);
    }

    fire_and_forget LibraryPage::UpdateSubscription(std::optional<uint32_t> id)
    {
        auto const lifetime = get_strong();
        auto proxyGroupIt =
            std::ranges::views::transform(lifetime->m_model->ProxyGroups(),
                                          [](auto const &model) { return model.as<ProxyGroupModel>(); }) |
            std::ranges::views::filter([&id](auto const &model) {
                return !model->IsManualGroup() && !model->IsUpdating && (!id.has_value() || model->Id() == *id);
            });
        std::vector const proxyGroups(proxyGroupIt.begin(), proxyGroupIt.end());
        try
        {
            for (auto &&model : proxyGroups)
            {
                model->IsUpdating = true;
            }
            lifetime->ProxySubscriptionUpdatesRunning$.get_subscriber().on_next(1);
            std::vector<std::pair<com_ptr<ProxyGroupModel>, FfiProxyGroupSubscription>> subscriptionInfoToAttach;
            subscriptionInfoToAttach.reserve(proxyGroups.size());
            auto const client = GetHttpClientForSubscription();

            co_await resume_background();

            hstring errors;
            auto res = std::make_shared<SubscriptionDownloadDecodeResult>();
            auto conn = FfiDbInstance.Connect();
            for (auto &&model : proxyGroups)
            {
                try
                {
                    auto const groupId = model->Id();
                    auto const subscription = conn.GetProxySubscriptionByProxyGroup(groupId);
                    co_await DownloadSubscriptionProxies(client, Uri{to_hstring(subscription.url)},
                                                         subscription.format.data(), res);
                    conn.BatchUpdateProxyInGroup(groupId, res->proxies.data(), res->proxies.size());
                    conn.UpdateProxySubscriptionRetrievedByProxyGroup(groupId, res->userinfo.upload_bytes_used,
                                                                      res->userinfo.download_bytes_used,
                                                                      res->userinfo.bytes_total, res->expiresAt);
                    subscriptionInfoToAttach.emplace_back(
                        std::make_pair(model, conn.GetProxySubscriptionByProxyGroup(groupId)));
                }
                catch (hresult_error const &hr)
                {
                    errors = errors + hstring{L"\r\n"} + model->Name() + L": " + hr.message();
                }
            }

            co_await resume_foreground(lifetime->Dispatcher());
            for (auto &&[model, subscriptionInfo] : subscriptionInfoToAttach)
            {
                model->AttachSubscriptionInfo(subscriptionInfo);
                if (model->Proxies() != nullptr)
                {
                    model->Proxies(nullptr);
                    LoadProxiesForProxyGroup(*model);
                }
            }
            if (!errors.empty())
            {
                NotifyUser(errors, L"更新出错");
            }
        }
        catch (...)
        {
            NotifyException(L"更新订阅");
        }
        co_await resume_foreground(lifetime->Dispatcher());
        for (auto &&model : proxyGroups)
        {
            model->IsUpdating = false;
        }
        lifetime->ProxySubscriptionUpdatesRunning$.get_subscriber().on_next(-1);
    }

    void LibraryPage::EditProxyInCurrentProxyGroup(com_ptr<ProxyModel> proxyModel) const
    {
        auto const isSubscription = m_model->CurrentProxyGroupModel().as<ProxyGroupModel>()->IsSubscription();
        auto const isReadonly = isSubscription && IsProxyGroupLocked();
        Frame().Navigate(xaml_typename<YtFlowApp::EditProxyPage>(), make<EditProxyPageParam>(isReadonly, proxyModel));
    }

    void LibraryPage::PopulateProxyGroupItemsForMenu()
    {
        ProxyGroupProxyDuplicateFlyout().Items().Clear();
        auto const proxyGroups = m_model->ProxyGroups();
        for (auto const proxyGroupModel : proxyGroups)
        {
            auto const proxyGroup = get_self<ProxyGroupModel>(proxyGroupModel);
            if (proxyGroup->IsSubscription())
            {
                continue;
            }

            MenuFlyoutItem const menuItemForDuplicate;
            menuItemForDuplicate.Text(proxyGroup->Name());
            menuItemForDuplicate.DataContext(proxyGroupModel);
            menuItemForDuplicate.Click({get_weak(), &LibraryPage::ProxyGroupItemDuplicate_Click});
            ProxyGroupProxyDuplicateFlyout().Items().Append(menuItemForDuplicate);
        }
    }

    void LibraryPage::ProxyGroupItem_Click(IInspectable const &sender, RoutedEventArgs const &)
    {
        auto const source = sender.as<FrameworkElement>();
        auto const model = source.DataContext().try_as<ProxyGroupModel>();
        if (model == nullptr)
        {
            return;
        }
        LoadProxiesForProxyGroup(*model);
        SetValue(m_isProxyGroupLockedProperty, box_value(true));
        m_model->CurrentProxyGroupModel(*model);
        UpdateSubscriptionCompatibilityStatus();
        VisualStateManager::GoToState(*this, L"DisplayProxyGroupView", true);
        isDetailedViewShown = true;
    }

    fire_and_forget LibraryPage::LoadProxiesForProxyGroup(YtFlowApp::ProxyGroupModel const &model)
    {
        try
        {
            auto const lifetime = get_strong();
            auto const modelLifetime = model;
            auto const proxyGroup = modelLifetime.as<ProxyGroupModel>();
            if (proxyGroup->Proxies() != nullptr)
            {
                co_return;
            }
            auto const proxyGroupId = proxyGroup->Id();

            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            auto const ffiProxies = conn.GetProxiesByProxyGroup(proxyGroupId);
            std::vector<YtFlowApp::ProxyModel> proxies;
            proxies.reserve(ffiProxies.size());
            std::transform(ffiProxies.begin(), ffiProxies.end(), std::back_inserter(proxies),
                           [](auto const &ffiProxy) { return make<ProxyModel>(ffiProxy); });
            auto const collection = single_threaded_observable_vector(std::move(proxies));
            co_await resume_foreground(lifetime->Dispatcher());

            proxyGroup->Proxies(std::move(collection));
        }
        catch (...)
        {
            NotifyException(L"Loading proxies for proxy group");
        }
    }

    void LibraryPage::ProxyGroupProxyList_SelectionChanged(IInspectable const &sender,
                                                           SelectionChangedEventArgs const &)
    {
        auto const selectedCount = sender.as<ListView>().SelectedItems().Size();
        SetValue(m_proxyGroupProxySelectedCountProperty, box_value(selectedCount));
    }

    fire_and_forget LibraryPage::ProxyGroupDeleteProxyButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        try
        {
            if (std::exchange(isDialogShown, true))
            {
                co_return;
            }
            auto const lifetime = get_strong();
            auto const selected = ProxyGroupProxyList().SelectedItems();
            auto const proxyGroup = m_model->CurrentProxyGroupModel();
            if (proxyGroup == nullptr)
            {
                co_return;
            }

            switch (selected.Size())
            {
            case 0:
                co_return;
            case 1: {
                auto const proxy = selected.GetAt(0).try_as<ProxyModel>();
                if (proxy == nullptr)
                {
                    co_return;
                }
                ProxyGroupDeleteProxyPlaceholder().Text(proxy->Name());
            }
            break;
            default:
                ProxyGroupDeleteProxyPlaceholder().Text(to_hstring(selected.Size()) + L" 个节点");
                break;
            }
            auto const dialogResult = co_await ProxyGroupProxyDeleteDialog().ShowAsync();
            lifetime->isDialogShown = false;
            if (dialogResult != ContentDialogResult::Primary)
            {
                co_return;
            }
            std::set<uint32_t> proxyIds;
            for (auto const selectedObj : selected)
            {
                auto const proxy = selectedObj.try_as<ProxyModel>();
                if (proxy == nullptr)
                {
                    continue;
                }
                proxyIds.insert(proxy->Id());
            }

            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            for (auto const id : proxyIds)
            {
                conn.DeleteProxy(id);
            }
            co_await resume_foreground(lifetime->Dispatcher());

            auto const existingProxies = get_self<ProxyGroupModel>(proxyGroup)->Proxies();
            for (uint32_t i = 0; i < existingProxies.Size();)
            {
                if (proxyIds.contains(get_self<ProxyModel>(existingProxies.GetAt(i))->Id()))
                {
                    existingProxies.RemoveAt(i);
                }
                else
                {
                    i++;
                }
            }
        }
        catch (...)
        {
            NotifyException(L"Deleting proxies");
        }
    }

    fire_and_forget LibraryPage::ProxyGroupAddProxyButton_Click(IInspectable const &sender, RoutedEventArgs const &e)
    {
        try
        {
            if (std::exchange(isDialogShown, true))
            {
                co_return;
            }
            auto const lifetime = get_strong();

            ProxyGroupProxyImportText().Text(L"");
            auto const dialogResult = co_await ProxyGroupProxyImportDialog().ShowAsync();
            lifetime->isDialogShown = false;
            if (dialogResult != ContentDialogResult::Primary)
            {
                co_return;
            }
            auto const inputText = ProxyGroupProxyImportText().Text();
            if (inputText.empty())
            {
                co_return;
            }
            auto const currentGroup = m_model->CurrentProxyGroupModel();
            auto const groupId = currentGroup.Id();

            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            int unrecognized = 0;
            int duplicates = 0;
            std::wstring input(inputText);
            std::replace(input.begin(), input.end(), L'\r', L'\n');
            uint32_t imported = 0;
            std::set<std::vector<uint8_t>> known;
            for (auto const &existing : conn.GetProxiesByProxyGroup(groupId))
            {
                if (existing.proxy_version == 0) known.emplace(existing.proxy.begin(), existing.proxy.end());
            }
            auto add = [&](std::string const &name, auto const &param) {
                if (!known.emplace(param.begin(), param.end()).second)
                {
                    ++duplicates;
                    return;
                }
                conn.CreateProxy(groupId, name.c_str(), param.data(), param.size(), 0);
                ++imported;
            };
            bool const yaml = std::ranges::any_of(std::ranges::views::split(input, L"\n"sv), [](auto line) {
                std::wstring_view view(line.begin(), line.end());
                auto const at = view.find_first_not_of(L" \t\ufeff");
                return at != std::wstring_view::npos && view.substr(at).starts_with(L"proxies:");
            });
            if (yaml)
            {
                char const *format = "clash";
                uint32_t skipped{};
                auto const decoded = DecodeSubscriptionProxies(to_string(inputText), format, skipped);
                unrecognized = static_cast<int>(skipped);
                if (!decoded)
                    throw hresult_invalid_argument(L"无法读取 Clash 节点。请检查 proxies 和协议参数。");
                auto const list = nlohmann::json::from_cbor(*decoded);
                for (auto const &item : list)
                    add(item.at("name").get<std::string>(), item.at("proxy").get_binary());
            }
            else
            {
                for (auto const wline : std::ranges::views::split(input, L"\n"sv))
                {
                    auto const line(to_string(std::wstring_view(wline.begin(), wline.end())));
                    std::string const trimmedLink(TrimSpaces(line));
                    if (trimmedLink.empty()) continue;
                    auto proxy = ConvertShareLinkToDataProxyV1(trimmedLink);
                    if (!proxy) { ++unrecognized; continue; }
                    add(proxy->first, proxy->second);
                }
            }

            co_await resume_foreground(lifetime->Dispatcher());
            if (imported > 0)
            {
                // Refresh with one collection replacement, not a layout pass per item.
                currentGroup.as<ProxyGroupModel>()->Proxies(nullptr);
                LoadProxiesForProxyGroup(currentGroup);
            }
            if (yaml)
            {
                NotifyUser(hstring{L"新增 "} + to_hstring(imported) + L" 个节点。另有 " + to_hstring(unrecognized) + L" 个不支持或无效的节点。已去重，粘贴仅导入节点。", L"Clash 节点");
                co_return;
            }
            NotifyUser(hstring{L"已导入 "} + to_hstring(imported) + L" 个节点，跳过 " +
                       to_hstring(duplicates) + L" 个重复节点和 " + to_hstring(unrecognized) + L" 条无效链接。", L"导入节点");
        }
        catch (...)
        {
            NotifyException(L"Importing proxies");
        }
    }

    fire_and_forget LibraryPage::ProxyGroupUnlockButton_Click(Windows::Foundation::IInspectable const &sender,
                                                              Windows::UI::Xaml::RoutedEventArgs const &e)
    {
        auto const lifetime = get_strong();
        if (std::exchange(isDialogShown, true))
        {
            co_return;
        }
        auto const dialogResult = co_await ProxyGroupUnlockDialog().ShowAsync();
        lifetime->isDialogShown = false;
        if (dialogResult != ContentDialogResult::Primary)
        {
            co_return;
        }
        SetValue(m_isProxyGroupLockedProperty, box_value(false));
    }

    void LibraryPage::ProxyGroupShareProxyButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        auto linkRange =
            std::views::transform(ProxyGroupProxyList().SelectedItems(),
                                  [](auto const &obj) { return obj.try_as<ProxyModel>(); }) |
            std::views::filter([](auto const &model) { return model != nullptr; }) |
            std::views::transform([](auto const &model) {
                auto const proxy = model->Proxy();
                std::span<uint8_t const> const proxyView(proxy.begin(), proxy.size());
                // TODO: count unrecognized
                return ConvertDataProxyToShareLink(to_string(model->Name()), proxyView, model->ProxyVersion());
            }) |
            std::views::filter([](auto const &link) { return link.has_value(); }) |
            std::views::transform([](auto &&link) { return std::forward<std::optional<std::string>>(link).value(); });
        bool isFirst = true;
        hstring text;
        for (auto const link : std::move(linkRange))
        {
            if (isFirst)
            {
                isFirst = false;
            }
            else
            {
                text = text + L"\r\n";
            }
            text = text + to_hstring(link);
        }
        ProxyGroupProxyExportText().Text(std::move(text));
        auto const _ = ProxyGroupProxyExportDialog().ShowAsync();
    }

    void LibraryPage::ProxyGroupEditProxyButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        auto const proxy = ProxyGroupProxyList().SelectedItem().try_as<ProxyModel>();
        if (!proxy)
        {
            return;
        }
        EditProxyInCurrentProxyGroup(proxy);
    }
    fire_and_forget LibraryPage::ProxyGroupItemDuplicate_Click(Windows::Foundation::IInspectable const &sender,
                                                               Windows::UI::Xaml::RoutedEventArgs const &)
    {
        try
        {
            auto const lifetime = get_strong();

            auto const targetGroup = sender.as<FrameworkElement>().DataContext().try_as<ProxyGroupModel>();
            if (targetGroup == nullptr)
            {
                co_return;
            }
            auto const targetGroupId = targetGroup->Id();
            auto const allProxies = ProxyGroupProxyList().Items();
            using std::ranges::sort;
            using std::ranges::to;
            using std::ranges::views::filter;
            using std::ranges::views::transform;
            auto items = ProxyGroupProxyList().SelectedItems() | to<std::vector>();
            sort(items, [&allProxies](auto const &lhs, auto const &rhs) {
                uint32_t lhsIndex{}, rhsIndex{};
                allProxies.IndexOf(lhs, lhsIndex);
                allProxies.IndexOf(rhs, rhsIndex);
                return lhsIndex < rhsIndex;
            });
            auto newProxies =
                items | transform([](auto const &item) { return item.try_as<ProxyModel>(); }) |
                filter([](auto const &item) { return static_cast<bool>(item); }) | transform([](auto const &proxy) {
                    return FfiDataProxy{
                        .id = INVALID_DB_ID, .name = to_string(proxy->Name()), .proxy = proxy->ProxyRaw()};
                }) |
                to<std::vector>();

            co_await resume_background();
            auto conn = FfiDbInstance.Connect();
            for (auto &proxy : newProxies)
            {
                try
                {
                    proxy.id =
                        conn.CreateProxy(targetGroupId, proxy.name.c_str(), proxy.proxy.data(), proxy.proxy.size(), 0);
                    // TODO: order_num
                }
                catch (...)
                {
                    NotifyException(L"Duplicating a proxy");
                }
            }

            co_await resume_foreground(lifetime->Dispatcher());
            size_t newProxyModelSize{};
            auto const targetGroupProxies = targetGroup->Proxies();
            for (auto &&newProxyModel : newProxies | filter([](auto const &proxy) {
                                            return proxy.id != INVALID_DB_ID;
                                        }) | transform([](auto const &proxy) { return make<ProxyModel>(proxy); }))
            {
                if (targetGroupProxies)
                {
                    targetGroupProxies.Append(std::move(newProxyModel));
                }
                newProxyModelSize++;
            }
            NotifyUser(L"已复制 " + to_hstring(newProxyModelSize) + L" 个节点至 " + targetGroup->Name(),
                       L"复制节点");
        }
        catch (...)
        {
            NotifyException(L"Duplicating proxies");
        }
    }
    uint32_t LibraryPage::ProxyGroupProxySelectedCount()
    {
        return ProxyGroupProxyList().SelectedItems().Size();
    }
    bool LibraryPage::IsProxyGroupLocked() const
    {
        return GetValue(m_isProxyGroupLockedProperty).try_as<bool>().value_or(true);
    }

    fire_and_forget LibraryPage::ProxyGroupNewProxyButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        try
        {
            if (isDialogShown)
            {
                co_return;
            }
            auto const lifetime = get_strong();
            auto const proxyGroup = get_self<ProxyGroupModel>(m_model->CurrentProxyGroupModel());
            if (proxyGroup == nullptr)
            {
                co_return;
            }
            auto const proxies = proxyGroup->Proxies();
            auto const existingProxyCount = proxies.Size();
            auto const proxyGroupId = proxyGroup->Id();

            bool isNameValid = false;
            hstring newProxyNameHstr;
            while (!isNameValid)
            {
                lifetime->isDialogShown = true;
                lifetime->ProxyGroupProxyCreateNameTextBox().Text(hstring(L"节点 ") +
                                                                  to_hstring(existingProxyCount + 1));
                auto const dialogResult = co_await lifetime->ProxyGroupProxyCreateDialog().ShowAsync();
                lifetime->isDialogShown = false;
                if (dialogResult != ContentDialogResult::Primary)
                {
                    co_return;
                }
                newProxyNameHstr = lifetime->ProxyGroupProxyCreateNameTextBox().Text();
                isNameValid = !newProxyNameHstr.empty();
            }
            auto const selectedTemplate =
                lifetime->ProxyGroupProxyCreateTemplateComboBox().SelectedItem().try_as<hstring>().value_or(hstring());

            std::string credential, serverHost;
            bool const vless = selectedTemplate == L"VLESS";
            if (vless || selectedTemplate == L"AnyTLS")
            {
                Windows::UI::Xaml::Controls::ContentDialog dialog;
                Windows::UI::Xaml::Controls::StackPanel panel;
                Windows::UI::Xaml::Controls::TextBox host;
                Windows::UI::Xaml::Controls::PasswordBox password;
                host.PlaceholderText(L"服务器域名或 IP");
                password.PlaceholderText(vless ? L"用户 UUID" : L"密码");
                panel.Children().Append(host);
                panel.Children().Append(password);
                dialog.Title(box_value(selectedTemplate));
                dialog.Content(panel);
                dialog.PrimaryButtonText(L"继续");
                dialog.SecondaryButtonText(L"取消");
                if (co_await dialog.ShowAsync() != ContentDialogResult::Primary) co_return;
                if (vless)
                {
                    GUID id{};
                    hstring guidStr = L"{" + password.Password() + L"}";
                    if (FAILED(CLSIDFromString(guidStr.c_str(), &id)) || password.Password() == L"00000000-0000-0000-0000-000000000000")
                    {
                        NotifyUser(L"请填写有效的用户 UUID。", selectedTemplate);
                        co_return;
                    }
                }
                serverHost = to_string(host.Text());
                credential = to_string(password.Password());
                if (serverHost.empty() || credential.empty())
                {
                    NotifyUser(L"请填写服务器和凭据。", selectedTemplate);
                    co_return;
                }
            }
            co_await resume_background();
            FfiProxy newProxy{};
            FfiProxyDest dest{.host = "example.com", .port = 1080};
            if (selectedTemplate == L"SOCKS5")
            {
                newProxy.legs = {FfiProxyLeg{.protocol = FfiProxyProtocolSocks5{}, .dest = std::move(dest)}};
            }
            else if (selectedTemplate == L"HTTP")
            {
                newProxy.legs = {FfiProxyLeg{.protocol = FfiProxyProtocolHttp{}, .dest = std::move(dest)}};
            }
            else if (selectedTemplate == L"Shadowsocks")
            {
                auto password = nlohmann::json::binary_t({0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64});
                newProxy.legs = {FfiProxyLeg{
                    .protocol = FfiProxyProtocolShadowsocks{.cipher = "aes-128-gcm", .password = std::move(password)},
                    .dest = std::move(dest)}};
                newProxy.udp_supported = true;
            }
            else if (vless)
            {
                dest.host = std::move(serverHost);
                dest.port = 443;
                newProxy.legs = {FfiProxyLeg{.protocol = FfiProxyProtocolVless{.user_id = std::move(credential)},
                                             .dest = std::move(dest),
                                             .tls = FfiProxyTls{.skip_cert_check = false}}};
                newProxy.udp_supported = true;
            }
            else if (selectedTemplate == L"AnyTLS")
            {
                dest.host = std::move(serverHost);
                dest.port = 443;
                nlohmann::json::binary_t secret(std::vector<uint8_t>(credential.begin(), credential.end()));
                newProxy.legs = {FfiProxyLeg{.protocol = FfiProxyProtocolAnyTls{.password = std::move(secret)},
                                             .dest = std::move(dest),
                                             .tls = FfiProxyTls{.skip_cert_check = false}}};
                newProxy.udp_supported = true;
            }
            else if (selectedTemplate == L"Trojan-GFW")
            {
                auto password = nlohmann::json::binary_t({0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64});
                newProxy.legs = {FfiProxyLeg{.protocol = FfiProxyProtocolTrojan{.password = std::move(password)},
                                             .dest = std::move(dest),
                                             .tls = FfiProxyTls{}}};
            }
            else if (selectedTemplate == L"Trojan-Go")
            {
                auto password = nlohmann::json::binary_t({0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64});
                newProxy.legs = {FfiProxyLeg{.protocol = FfiProxyProtocolTrojan{.password = std::move(password)},
                                             .dest = std::move(dest),
                                             .obfs = FfiProxyObfsWebSocket{.path = "/"},
                                             .tls = FfiProxyTls{}}};
            }
            else if (selectedTemplate == L"VMess + WebSocket + TLS")
            {
                auto password = nlohmann::json::binary_t(
                    {0xab, 0x94, 0xe0, 0xfc, 0x56, 0x21, 0x8e, 0xeb, 0x08, 0xb4, 0x4c, 0xce, 0xd6, 0xb3, 0xd2, 0x66});
                newProxy.legs = {FfiProxyLeg{
                    .protocol =
                        FfiProxyProtocolVMess{.user_id = std::move(password), .alter_id = 0, .security = "auto"},
                    .dest = std::move(dest),
                    .obfs = FfiProxyObfsWebSocket{.path = "/"},
                    .tls = FfiProxyTls{}}};
            }
            else
            {
                co_return;
            }
            auto const proxyBuf = nlohmann::json::to_cbor(newProxy);
            auto dataProxyBuf = unwrap_ffi_byte_buffer(
                ytflow_core::ytflow_app_proxy_data_proxy_compose_v1(proxyBuf.data(), proxyBuf.size()));

            auto conn = FfiDbInstance.Connect();
            auto newProxyName = to_string(newProxyNameHstr);
            auto const newProxyId =
                conn.CreateProxy(proxyGroupId, newProxyName.c_str(), dataProxyBuf.data(), dataProxyBuf.size(), 0);

            co_await resume_foreground(lifetime->Dispatcher());
            auto newProxyModel = make_self<ProxyModel>(FfiDataProxy{.id = newProxyId,
                                                                    .name = std::move(newProxyName),
                                                                    .order_num = 0, // TODO: order_num
                                                                    .proxy = std::move(dataProxyBuf),
                                                                    .proxy_version = 0});
            proxies.Append(*newProxyModel);
            lifetime->EditProxyInCurrentProxyGroup(std::move(newProxyModel));
        }
        catch (...)
        {
            NotifyException(L"Creating new proxy");
        }
    }
}
