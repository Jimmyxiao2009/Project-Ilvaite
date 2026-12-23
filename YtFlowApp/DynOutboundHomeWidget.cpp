#include "pch.h"
#include "DynOutboundHomeWidget.h"
#if __has_include("DynOutboundHomeWidget.g.cpp")
#include "DynOutboundHomeWidget.g.cpp"
#endif

#include "DynOutboundProxyModel.h"
#include "UI.h"
#include "PhoneUi.h"
#include <algorithm>
#include <winrt/Windows.ApplicationModel.DataTransfer.h>
#include <winrt/Windows.Storage.Pickers.h>
#include <winrt/Windows.Storage.FileProperties.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Security.Cryptography.Certificates.h>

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
        uint32_t revision;
        std::vector<nlohmann::json> policies;
    };
    NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(DynOutboundListProxiesRes, proxies, revision, policies)

    DynOutboundHomeWidget::DynOutboundHomeWidget(hstring pluginName, std::shared_ptr<std::vector<uint8_t>> sharedInfo,
                                                 RequestSender sendRequest)
        : m_pluginName(std::move(pluginName)), m_sharedInfo(std::move(sharedInfo)),
          m_sendRequest(std::move(sendRequest))
    {
        InitializeComponent();
        for (int i = 2; i <= 30; ++i) ProbeTimeout().Items().Append(box_value(to_hstring(i)));
        for (int i = 1; i <= 4; ++i) ProbeParallel().Items().Append(box_value(to_hstring(i)));
        ProbeGroup().SelectionChanged([weak = get_weak()](auto const &, auto const &) {
            if (auto self = weak.get(); self && !self->m_loadingGroups)
            {
                self->m_offerAfterProbe = false;
                self->SetProbeLabel();
                auto index = self->ProbeGroup().SelectedIndex();
                if (index > 0 && static_cast<size_t>(index) <= self->m_kinds.size())
                    self->ProbeStrategy().SelectedIndex(self->m_kinds[index - 1] == "fallback" ? 1 : 0);
            }
        });
    }

    void DynOutboundHomeWidget::SetProbeLabel()
    {
        hstring label = m_running ? L"停止测速" : (ProbeGroup().SelectedIndex() > 0 ? L"分组测速" : L"全部测速");
        ProbeButton().Content(box_value(label));
        auto i = ProbeGroup().SelectedIndex();
        bool rotation = i > 0 && static_cast<size_t>(i) <= m_kinds.size() && m_kinds[i - 1] == "load-balance";
        ProbeStrategy().Visibility(rotation ? Visibility::Collapsed : Visibility::Visible);
    }

    void DynOutboundHomeWidget::UpdateInfo()
    {
        try
        {
            auto const doc = nlohmann::json::from_cbor(*m_sharedInfo);
            auto const &name = doc.at("current_proxy_name");
            auto const label = name.is_string() ? to_hstring(name.get<std::string>()) : hstring{L"尚未选择"};
            if (ProxyNameText().Text() != label || DiagnosticName().Text() != label)
            {
                ProxyNameText().Text(label);
                DiagnosticName().Text(label);
            }
            if (auto summary = m_summary.get(); summary && summary.Text() != label) summary.Text(label);
            auto const &idx = doc.at("current_proxy_idx");
            hstring state = L"请在节点列表中点选一项";
            if (idx.is_number()) state = hstring{L"已加载节点 #"} + to_hstring(idx.get<uint32_t>() + 1);
            if (NodeStatus().Text() != state) NodeStatus().Text(state);
            auto const &key = doc.at("leaf_key");
            auto leafKey = key.is_string() ? to_hstring(key.get<std::string>()) : hstring{};
            if (m_leafKey != leafKey)
            {
                m_leafKey = leafKey;
                LeafPanel().Visibility(leafKey.empty() ? Visibility::Collapsed : Visibility::Visible);
                LeafTools().Visibility(Visibility::Collapsed);
                LeafHint().Text(L"");
            }
            auto const pinned = doc.at("pinned").get<bool>();
            auto const compatibility = doc.value("compatibility_active", false);
            if (!leafKey.empty())
            {
                hstring policy = pinned ? L"当前策略 · 绑定证书并验证主机名" :
                    compatibility ? L"当前策略 · 订阅授权兼容模式（未验证代理服务器身份）" :
                    L"当前策略 · 内置和系统根证书，验证主机名";
                auto const &hints = doc.at("hints");
                if (hints.is_object())
                {
                    if (hints.at("skip_cert_verify") == true && !compatibility)
                        policy = policy + L"\n订阅声明证书兼容选项。目前仍严格验证，可在订阅设置中调整。";
                    if (hints.at("client_fingerprint") == "chrome")
                        policy = policy + L"\n订阅指定 Chrome 指纹，当前使用 OpenSSL。";
                    else if (hints.at("client_fingerprint").is_string())
                        policy = policy + L"\n未模拟订阅指定的浏览器指纹。";
                    if (hints.at("tfo") == true) policy = policy + L"\n未启用 TCP 快速打开。";
                }
                if (TlsPolicy().Text() != policy) TlsPolicy().Text(policy);
            }
            m_pinCount = doc.at("pin_count").get<uint32_t>();
            if (!leafKey.empty())
            {
                auto const &candidate = doc.at("candidate");
                hstring hint;
                if (candidate == "multiple")
                    hint = L"收到多张不同证书。仅展示第一张，请逐张独立核对。";
                else if (candidate == "ready")
                    hint = L"收到未信任的自签名证书 [18]。点“节点证书”核对。";
                else if (candidate == "large")
                    hint = L"证书过大，无法保存。";
                if (pinned) hint = hstring{L"已绑定 "} + to_hstring(m_pinCount) + L" / 4 张。" + hint;
                if (LeafStatus().Text() != hint) LeafStatus().Text(hint);
            }
            auto const &probe = doc.at("probe");
            auto const running = probe.at("running").get<bool>();
            auto const automatic = probe.at("automatic").get<bool>();
            auto const &single = probe.at("current_delay");
            auto const reviews = probe.value("review_count", 0u);
            ReviewBatch().Visibility(reviews && !running && !automatic ? Visibility::Visible : Visibility::Collapsed);
            m_hasSelection = idx.is_number();
            if (!m_settingsLoaded)
            {
                auto const &opts = probe.at("options");
                ProbeUrl().Text(to_hstring(opts.at("url").get<std::string>()));
                ProbeTimeout().SelectedIndex(opts.at("seconds").get<int>() - 2);
                ProbeParallel().SelectedIndex(opts.at("parallel").get<int>() - 1);
                ProbeStrategy().SelectedIndex(opts.at("fallback").get<bool>() ? 1 : 0);
                m_settingsLoaded = true;
            }
            CurrentProbe().IsEnabled(m_hasSelection && !running && !automatic && !m_busy && !m_changingLeaf);
            auto const done = probe.at("done").get<uint32_t>();
            auto const &delays = probe.at("delays");
            auto const total = probe.at("total").get<uint32_t>();
            auto const sameList = doc.at("revision").get<uint32_t>() == m_revision;
            if (AutoSwitch().IsOn() != automatic)
            {
                m_syncing = true;
                AutoSwitch().IsOn(automatic);
                m_syncing = false;
            }
            if (running != m_running)
            {
                m_running = running;
                SetProbeLabel();
                ProbeProgress().Visibility(running && !single.is_number() ? Visibility::Visible : Visibility::Collapsed);
            }
            if (reviews && !running && !automatic && !m_changingLeaf && sameList)
            {
                BatchHint().Text(to_hstring(reviews) + L" 个地址待核对。请选择对应的订阅分组。");
                if (!m_busy && !m_selecting && m_offerAfterProbe &&
                    probe.value("review_round", uint64_t{}) != m_previousRound)
                {
                    m_offerAfterProbe = false;
                    ReviewBatch_Click(nullptr, nullptr);
                }
            }
            ProbeProgress().Maximum(static_cast<double>(total ? total : 1));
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
            if (single.is_number())
            {
                auto const delay = single.get<int>();
                if (running) status = L"正在测试当前节点…";
                else if (delay > 0) status = hstring{L"当前节点 HTTPS 204 成功 · "} + to_hstring(delay) + L" ms";
                else status = L"当前节点未通过 HTTPS 204 测试，请查看证书状态和连接日志。";
            }
            else if (running) status = hstring{L"正在测速  "} + to_hstring(done) + L" / " + to_hstring(total);
            else if (probe.at("switch_error").get<bool>()) status = L"切换失败，已保留原节点";
            else if (done && passed)
            {
                status = to_hstring(passed) + L" 个可用 · 最低 " + to_hstring(best) + L" ms";
                auto rotating = probe.value("rotating", 0u);
                if (rotating) status = status + L" · 正在轮询 " + to_hstring(rotating) + L" 个节点";
                else if (probe.at("switched").get<bool>()) status = status + L" · 已自动选择";
            }
            else if (done) status = L"未测到可用节点，已保留原选择";
            else status = L"点“全部测速”检查所有节点";
            if (reviews && !running && !automatic)
                status = status + L" · 诊断中可批量核对证书";
            if (ProbeStatus().Text() != status) ProbeStatus().Text(status);
            bool changed = false;
            for (auto const &node : m_nodes)
            {
                auto model = get_self<DynOutboundProxyModel>(node);
                auto nodeIdx = model->Idx();
                auto const ms = sameList && nodeIdx < delays.size() ? delays[nodeIdx].get<int>() : 0;
                changed |= model->Delay() != ms;
                model->SetLatency(ms, ms != -2 && running && !single.is_number());
                model->SetCurrent(sameList && idx.is_number() && nodeIdx == idx.get<uint32_t>() && model->Name() == label);
            }
            if (running || changed) m_sorted = false;
            if (!running && !m_sorted && SortFast().IsChecked().Value()) ShowMatches();
            if (!m_initialLoad)
            {
                m_initialLoad = true;
                SelectProxyButton_Click(nullptr, nullptr);
            }
        }
        catch (...)
        {
            ProbeStatus().Text(L"暂时无法读取测速状态");
        }
    }

    void DynOutboundHomeWidget::Leaf_Click(IInspectable const &, RoutedEventArgs const &)
    {
        LeafTools().Visibility(LeafTools().Visibility() == Visibility::Visible ? Visibility::Collapsed : Visibility::Visible);
    }

    fire_and_forget DynOutboundHomeWidget::ReviewBatch_Click(IInspectable const &, RoutedEventArgs const &)
    {
        using namespace Windows::Security::Cryptography;
        using namespace Windows::Storage;
        if (m_detached || m_busy || m_selecting || m_changingLeaf || m_running || AutoSwitch().IsOn()) co_return;
        auto lifetime = get_strong();
        auto dispatcher = Dispatcher();
        auto const revision = m_revision;
        m_changingLeaf = true;
        ReviewBatch().IsEnabled(false);
        AutoSwitch().IsEnabled(false);
        ProbeGroup().IsEnabled(false);
        m_offerAfterProbe = false;
        bool saved = false;
        hstring message = L"未更改。请选择一个订阅分组，完成分组测速后重试。";
        try
        {
            auto const selected = ProbeGroup().SelectedIndex();
            auto const group = selected > 0 ? m_groups.at(selected - 1) : 0u;
            auto args = nlohmann::json::to_cbor(nlohmann::json::array({revision, group}));
            auto data = co_await lifetime->m_sendRequest("review_batch", args);
            co_await resume_foreground(dispatcher);
            if (m_detached) co_return;
            auto const items = nlohmann::json::from_cbor(data);
            if (items.is_array() && !items.empty() && items.size() <= 128 && revision == m_revision)
            {
                auto values = ApplicationData::Current().LocalSettings().Values();
                std::vector<std::pair<hstring, hstring>> pending;
                auto sha = Windows::Security::Cryptography::Core::HashAlgorithmProvider::OpenAlgorithm(
                    Windows::Security::Cryptography::Core::HashAlgorithmNames::Sha256());
                hstring summary{L"仅绑定下列证书。收到的自签名证书可能来自冒充者，请通过独立渠道核对所有 SHA-256。无法确认请取消。绑定后仍检查主机名和有效期。"};
                uint32_t const subscription = items.at(0).at("group").get<uint32_t>();
                if (!subscription || (group && subscription != group)) throw hresult_invalid_argument();
                // Never let a subscription inject line breaks or directional
                // overrides into the fingerprint confirmation.
                auto label = [](hstring const &input) {
                    std::wstring clean;
                    for (auto ch : input)
                    {
                        if (clean.size() >= 64) break;
                        if (ch < 0x20 || (ch >= 0x7f && ch <= 0x9f) ||
                            (ch >= 0x200b && ch <= 0x200f) || (ch >= 0x2028 && ch <= 0x202e) ||
                            (ch >= 0x2066 && ch <= 0x2069)) continue;
                        clean.push_back(ch);
                    }
                    if (!clean.empty() && clean.back() >= 0xd800 && clean.back() <= 0xdbff) clean.pop_back();
                    return hstring{clean};
                };
                for (auto const &item : items)
                {
                    if (item.at("group").get<uint32_t>() != subscription) throw hresult_invalid_argument();
                    auto const key = item.at("key").get<std::string>();
                    if (key.size() != 64 || key.find_first_not_of("0123456789abcdef") != std::string::npos)
                        throw hresult_invalid_argument();
                    auto const slot = hstring{L"Ilvaite.Leaf.v1."} + to_hstring(key);
                    if (values.HasKey(slot)) throw hresult_invalid_argument();
                    auto const encoded = to_hstring(item.at("der").get<std::string>());
                    auto der = CryptographicBuffer::DecodeFromBase64String(encoded);
                    if (!der.Length() || der.Length() > 3000) throw hresult_invalid_argument();
                    Certificates::Certificate cert{der};
                    if (!CryptographicBuffer::Compare(der, cert.GetCertificateBlob())) throw hresult_invalid_argument();
                    auto hex = CryptographicBuffer::EncodeToHexString(sha.HashData(der));
                    auto const index = item.at("idx").get<uint32_t>();
                    auto const node = std::find_if(m_nodes.begin(), m_nodes.end(), [index](auto const &n) {
                        return get_self<DynOutboundProxyModel>(n)->Idx() == index;
                    });
                    if (node == m_nodes.end()) throw hresult_invalid_argument();
                    auto model = get_self<DynOutboundProxyModel>(*node);
                    if (pending.empty()) summary = summary + L"\n\n订阅 #" + to_hstring(subscription) + L"  " + label(model->GroupName());
                    summary = summary + L"\n\n#" + to_hstring(index + 1) + L"  " + label(model->Name()) + L"\n";
                    for (uint32_t i = 0; i < hex.size(); i += 8)
                        summary = summary + hstring{hex.c_str() + i, 8} + L" ";
                    pending.emplace_back(slot, encoded);
                }
                Controls::ContentDialog dialog;
                Controls::TextBlock body;
                body.TextWrapping(Windows::UI::Xaml::TextWrapping::Wrap);
                body.IsTextSelectionEnabled(true);
                body.Text(summary);
                Controls::ScrollViewer scroll;
                scroll.MaxHeight(280);
                scroll.Content(body);
                dialog.Title(box_value(to_hstring(static_cast<uint32_t>(pending.size())) + L" 张 AnyTLS 证书"));
                dialog.Content(scroll);
                dialog.PrimaryButtonText(L"已核对并绑定");
                dialog.SecondaryButtonText(L"取消");
                message = L"已取消，未添加证书。";
                if (co_await dialog.ShowAsync() == Controls::ContentDialogResult::Primary)
                {
                    if (m_detached) co_return;
                    auto latest = co_await lifetime->m_sendRequest("review_batch", args);
                    co_await resume_foreground(dispatcher);
                    if (m_detached) co_return;
                    if (latest != data || revision != m_revision || m_running || AutoSwitch().IsOn())
                        throw hresult_invalid_argument();
                    size_t written = 0;
                    try
                    {
                        for (auto const &[slot, certificate] : pending)
                        {
                            if (values.HasKey(slot)) throw hresult_invalid_argument();
                            values.Insert(slot, box_value(certificate));
                            ++written;
                        }
                    }
                    catch (...)
                    {
                        while (written) values.TryRemove(pending[--written].first);
                        throw;
                    }
                    saved = true;
                    auto response = co_await lifetime->m_sendRequest("reload_batch", args);
                    co_await resume_foreground(dispatcher);
                    if (m_detached) co_return;
                    if (nlohmann::json::from_cbor(response) != true) throw hresult_invalid_argument();
                    message = L"本机已保存证书。正在重新测速。";
                    m_changingLeaf = false;
                    ReviewBatch().IsEnabled(true);
                    ProbeGroup().IsEnabled(true);
                    AutoSwitch().IsEnabled(true);
                    BatchHint().Text(message);
                    RunProbe(false, false);
                    co_return;
                }
            }
        }
        catch (...)
        {
            message = saved ? L"证书已保存，请断开重连后再测速。" : L"未完成绑定。请确认列表和证书未变化，重新测速。";
        }
        co_await resume_foreground(dispatcher);
        if (m_detached) co_return;
        m_changingLeaf = false;
        ReviewBatch().IsEnabled(true);
        AutoSwitch().IsEnabled(true);
        ProbeGroup().IsEnabled(true);
        BatchHint().Text(message);
    }

    void DynOutboundHomeWidget::ReviewLeaf_Click(IInspectable const &, RoutedEventArgs const &)
    {
        ChangeLeaf(false, true);
    }

    concurrency::task<std::vector<uint8_t>> DynOutboundHomeWidget::ReadCandidate(hstring const &key)
    {
        return m_sendRequest("observed_leaf", nlohmann::json::to_cbor(to_string(key)));
    }

    void DynOutboundHomeWidget::ImportLeaf_Click(IInspectable const &, RoutedEventArgs const &)
    {
        ChangeLeaf(false);
    }

    void DynOutboundHomeWidget::RemoveLeaf_Click(IInspectable const &, RoutedEventArgs const &)
    {
        ChangeLeaf(true);
    }

    fire_and_forget DynOutboundHomeWidget::ChangeLeaf(bool remove, bool review)
    {
        using namespace Windows::Security::Cryptography;
        using namespace Windows::Storage;
        auto const lifetime = get_strong();
        if (m_changingLeaf || m_busy || m_selecting || m_leafKey.size() != 64) co_return;
        if (m_running || AutoSwitch().IsOn())
        {
            LeafHint().Text(L"请先停止测速并关闭自动切换。");
            co_return;
        }
        auto const key = m_leafKey;
        auto const name = ProxyNameText().Text();
        auto const count = m_pinCount;
        if (!remove && count >= 4)
        {
            LeafHint().Text(L"已绑定 4 张。若证书持续变化，请先联系服务商核实。");
            co_return;
        }
        auto const setting = hstring{L"Ilvaite.Leaf.v1."} + key;
        auto const slot = [setting](uint32_t n) -> hstring {
            if (!n) return setting;
            return setting + L"." + to_hstring(n);
        };
        m_changingLeaf = true;
        bool saved = false;
        hstring message = L"已取消";
        try
        {
            hstring encoded;
            std::vector<uint8_t> candidate;
            bool multiple = false;
            hstring details = L"移除此节点的所有证书绑定，恢复内置和系统根证书校验？";
            bool ready = remove;
            if (!remove)
            {
                Windows::Storage::Streams::IBuffer der{nullptr};
                if (review)
                {
                    candidate = co_await lifetime->ReadCandidate(key);
                    auto const doc = nlohmann::json::from_cbor(candidate);
                    auto const state = doc.at(0).get<std::string>();
                    multiple = state == "multiple";
                    if (state == "ready" || multiple)
                    {
                        der = CryptographicBuffer::DecodeFromBase64String(to_hstring(doc.at(1).get<std::string>()));
                    }
                    else if (state == "large") message = L"证书超过 3000 字节，无法在本机绑定。";
                    else if (state == "empty") message = L"尚未收到新的自签名证书。请点“测试当前节点”后再试。";
                    else message = L"请重新选择单跳 AnyTLS 节点。";
                    co_await resume_foreground(lifetime->Dispatcher());
                    if (m_detached) co_return;
                }
                else
                {
                    Pickers::FileOpenPicker picker;
                    picker.SuggestedStartLocation(Pickers::PickerLocationId::Downloads);
                    for (auto suffix : {L".cer", L".der", L".crt", L".pem"})
                        picker.FileTypeFilter().Append(suffix);
                    auto file = co_await picker.PickSingleFileAsync();
                    if (file)
                    {
                        auto properties = co_await file.GetBasicPropertiesAsync();
                        if (!properties.Size() || properties.Size() > 8192) throw hresult_invalid_argument();
                        der = co_await FileIO::ReadBufferAsync(file);
                        if (!der.Length() || der.Length() > 8192) throw hresult_invalid_argument();
                        if (der.data()[0] != 0x30)
                        {
                            auto pem = to_string(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, der));
                            constexpr std::string_view begin = "-----BEGIN CERTIFICATE-----";
                            constexpr std::string_view end = "-----END CERTIFICATE-----";
                            auto const a = pem.find(begin);
                            auto const b = pem.find(end);
                            if (a == std::string::npos || b == std::string::npos || b <= a + begin.size() ||
                                pem.find("-----BEGIN ", a + 1) != std::string::npos || pem.find("PRIVATE KEY") != std::string::npos)
                                throw hresult_invalid_argument();
                            auto body = pem.substr(a + begin.size(), b - a - begin.size());
                            std::erase_if(body, [](char c) { return c == '\n' || c == '\r' || c == ' ' || c == '\t'; });
                            der = CryptographicBuffer::DecodeFromBase64String(to_hstring(body));
                        }
                    }
                }
                if (der)
                {
                    if (!der.Length() || der.Length() > 3000) throw hresult_invalid_argument();
                    Certificates::Certificate cert{der};
                    if (!CryptographicBuffer::Compare(der, cert.GetCertificateBlob())) throw hresult_invalid_argument();
                    auto hash = Windows::Security::Cryptography::Core::HashAlgorithmProvider::OpenAlgorithm(
                        Windows::Security::Cryptography::Core::HashAlgorithmNames::Sha256());
                    auto hex = CryptographicBuffer::EncodeToHexString(hash.HashData(der));
                    std::wstring digest;
                    for (uint32_t i = 0; i < hex.size(); i += 8)
                    {
                        if (i) digest += L" ";
                        digest.append(hex.c_str() + i, 8);
                    }
                    auto const prompt = review
                        ? L"这张证书来自未通过验证的连接。首次绑定可能信任冒充者，导致凭据或流量泄露。请独立核对 SHA-256，无法确认请取消。\n\n"
                        : L"请向服务商独立核对服务器证书 SHA-256。若不一致请取消。\n\n";
                    details = hstring{prompt} + hstring{digest};
                    if (multiple) details = hstring{L"此节点返回不同证书。仅添加下方指纹对应的一张。\n\n"} + details;
                    if (count) details = details + L"\n\n原有绑定仍有效。";
                    encoded = CryptographicBuffer::EncodeToBase64String(der);
                    ready = true;
                }
            }
            if (!m_detached && ready && key == m_leafKey)
            {
                Controls::ContentDialog dialog;
                Controls::TextBlock body;
                body.TextWrapping(Windows::UI::Xaml::TextWrapping::Wrap);
                body.Text(name + L"\n\n" + details);
                Controls::ScrollViewer scroll;
                scroll.MaxHeight(260);
                scroll.Content(body);
                dialog.Title(box_value(L"AnyTLS 节点证书"));
                dialog.Content(scroll);
                dialog.PrimaryButtonText(remove ? L"移除" : L"核对后绑定");
                dialog.SecondaryButtonText(L"取消");
                if (co_await dialog.ShowAsync() == Controls::ContentDialogResult::Primary)
                {
                    if (review)
                    {
                        auto latest = co_await lifetime->ReadCandidate(key);
                        co_await resume_foreground(lifetime->Dispatcher());
                        if (m_detached) co_return;
                        if (latest != candidate || count != m_pinCount) throw hresult_invalid_argument();
                    }
                    if (key != m_leafKey || m_running || AutoSwitch().IsOn()) throw hresult_invalid_argument();
                    if (m_detached) co_return;
                    auto values = ApplicationData::Current().LocalSettings().Values();
                    if (count != m_pinCount) throw hresult_invalid_argument();
                    if (remove)
                    {
                        for (uint32_t n = 4; n > 0; --n)
                        {
                            auto const k = slot(n - 1);
                            if (values.HasKey(k)) values.Remove(k);
                        }
                    }
                    else
                    {
                        for (uint32_t n = 0; n < count; ++n)
                        {
                            if (unbox_value<hstring>(values.Lookup(slot(n))) == encoded)
                                throw hresult_invalid_argument();
                        }
                        if (values.HasKey(slot(count))) throw hresult_invalid_argument();
                        values.Insert(slot(count), box_value(encoded));
                    }
                    saved = true;
                    auto bytes = co_await lifetime->m_sendRequest("reload_leaf", nlohmann::json::to_cbor(to_string(key)));
                    bool const ok = nlohmann::json::from_cbor(bytes).get<bool>();
                    message = ok ? L"已应用于新连接。请断开重连，再检查日志。" : L"已保存，请断开并重新连接。";
                }
            }
        }
        catch (...)
        {
            if (saved) message = L"已保存，请断开并重新连接。";
            else if (review) message = L"未绑定。节点或证书发生变化，或系统无法读取该证书。请重新检查。";
            else message = L"未更改。请确认节点未切换，文件为单张公钥证书（DER 最多 3000 字节）。";
        }
        co_await resume_foreground(lifetime->Dispatcher());
        if (m_detached) co_return;
        m_changingLeaf = false;
        if (key == m_leafKey) LeafHint().Text(message);
    }

    void DynOutboundHomeWidget::Log_Click(IInspectable const &, RoutedEventArgs const &)
    {
        bool const open = LogPanel().Visibility() != Visibility::Visible;
        LogPanel().Visibility(open ? Visibility::Visible : Visibility::Collapsed);
        LogButton().Content(box_value(open ? hstring{L"收起日志"} : hstring{L"连接日志"}));
        if (open) ReadLog(false);
    }

    void DynOutboundHomeWidget::RefreshLog_Click(IInspectable const &, RoutedEventArgs const &)
    {
        ReadLog(false);
    }

    void DynOutboundHomeWidget::ClearLog_Click(IInspectable const &, RoutedEventArgs const &)
    {
        ReadLog(true);
    }

    fire_and_forget DynOutboundHomeWidget::ReadLog(bool clear)
    {
        if (m_reading) co_return;
        auto const lifetime = get_strong();
        m_reading = true;
        LogHint().Text(L"正在读取…");
        bool ok = false;
        hstring text;
        try
        {
            auto bytes = co_await lifetime->m_sendRequest(clear ? "clear_diagnostics" : "diagnostics",
                                                          nlohmann::json::to_cbor(nullptr));
            if (!clear) text = to_hstring(nlohmann::json::from_cbor(bytes).get<std::string>());
            ok = true;
        }
        catch (...) {}
        co_await resume_foreground(lifetime->Dispatcher());
        if (m_detached) co_return;
        m_reading = false;
        if (ok)
        {
            LogText().Text(text);
            LogText().Select(static_cast<int32_t>(text.size()), 0);
            LogHint().Text(clear ? L"日志已清空" : L"最新记录在底部，时间为相对毫秒");
        }
        else LogHint().Text(L"无法读取内核日志，请检查 VPN 连接");
    }

    void DynOutboundHomeWidget::CopyLog_Click(IInspectable const &, RoutedEventArgs const &)
    {
        try
        {
            using namespace Windows::ApplicationModel::DataTransfer;
            auto const text = LogText().Text();
            if (text.empty()) return;
            DataPackage package;
            package.SetText(text);
            Clipboard::SetContent(package);
            LogHint().Text(L"已复制当前日志");
        }
        catch (...)
        {
            LogHint().Text(L"复制失败，请选中日志文字手动复制");
        }
    }

    void DynOutboundHomeWidget::CurrentProbe_Click(IInspectable const &, RoutedEventArgs const &)
    {
        if (!m_changingLeaf && !m_running && !AutoSwitch().IsOn() && m_hasSelection)
            RunProbe(false, false, true);
    }

    void DynOutboundHomeWidget::Probe_Click(IInspectable const &, RoutedEventArgs const &)
    {
        RunProbe(m_running, AutoSwitch().IsOn());
    }

    void DynOutboundHomeWidget::AutoSwitch_Toggled(IInspectable const &, RoutedEventArgs const &)
    {
        if (!m_syncing) RunProbe(!AutoSwitch().IsOn(), AutoSwitch().IsOn());
    }

    fire_and_forget DynOutboundHomeWidget::RunProbe(bool stop, bool automatic, bool current)
    {
        auto const lifetime = get_strong();
        if (m_busy || m_selecting || m_changingLeaf || m_detached) co_return;
        auto dispatcher = Dispatcher();
        m_busy = true;
        ProbeButton().IsEnabled(false);
        AutoSwitch().IsEnabled(false);
        SelectProxyButton().IsEnabled(false);
        CurrentProbe().IsEnabled(false);
        hstring error;
        try
        {
            if (stop)
            {
                m_offerAfterProbe = false;
                co_await lifetime->m_sendRequest("stop_probe", nlohmann::json::to_cbor(nullptr));
            }
            else
            {
                if (m_nodes.empty()) co_await LoadNodes();
                if (m_detached) co_return;
                auto const group = ProbeGroup().SelectedIndex();
                auto opts = nlohmann::json::object();
                opts["url"] = to_string(ProbeUrl().Text());
                opts["seconds"] = ProbeTimeout().SelectedIndex() + 2;
                opts["parallel"] = ProbeParallel().SelectedIndex() + 1;
                opts["fallback"] = ProbeStrategy().SelectedIndex() == 1;
                opts["group"] = nullptr;
                if (group > 0) opts["group"] = m_groups.at(group - 1);
                opts["policy"] = nullptr;
                if (group > 0 && !m_policies.at(group - 1).empty()) opts["policy"] = m_policies.at(group - 1);
                auto doc = nlohmann::json::from_cbor(*m_sharedInfo);
                m_offerAfterProbe = false;
                m_previousRound = doc.at("probe").value("review_round", uint64_t{});
                BatchHint().Text(L"");
                // "All nodes" is the default. Include it when there is only
                // one subscription, even if it has multiple policy groups.
                if (!current && !automatic && !m_groups.empty() &&
                    (group > 0 || std::all_of(m_groups.begin(), m_groups.end(),
                        [this](auto id) { return id == m_groups.front(); })))
                {
                    try
                    {
                        auto const id = group > 0 ? m_groups.at(group - 1) : m_groups.front();
                        auto const key = hstring{L"Ilvaite.OfferReview.v1."} + to_hstring(id);
                        auto values = Windows::Storage::ApplicationData::Current().LocalSettings().Values();
                        if (values.HasKey(key)) m_offerAfterProbe = values.Lookup(key).try_as<bool>().value_or(false);
                    }
                    catch (...) { /* Optional UI hints must not block a probe. */ }
                }
                auto args = nlohmann::json::array({m_revision, automatic, current, doc.at("current_proxy_idx"), opts});
                auto reply = co_await lifetime->m_sendRequest("measure", nlohmann::json::to_cbor(args));
                if (!nlohmann::json::from_cbor(reply).get<bool>())
                {
                    m_offerAfterProbe = false;
                    error = L"未启动测速，请刷新列表并检查分组和 HTTPS 地址。";
                }
            }
        }
        catch (...) { m_offerAfterProbe = false; error = L"测速请求未确认，请检查 VPN 状态。"; }
        co_await resume_foreground(dispatcher);
        if (m_detached) co_return;
        m_busy = false;
        ProbeButton().IsEnabled(true);
        AutoSwitch().IsEnabled(true);
        SelectProxyButton().IsEnabled(true);
        UpdateInfo();
        if (!error.empty()) ProbeStatus().Text(error);
    }

    fire_and_forget DynOutboundHomeWidget::SelectProxyButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        auto const lifetime = get_strong();
        if (m_busy || m_selecting || m_changingLeaf || m_detached) co_return;
        m_busy = true;
        SelectProxyButton().IsEnabled(false);
        ProbeButton().IsEnabled(false);
        AutoSwitch().IsEnabled(false);
        bool loaded = false;
        try
        {
            co_await LoadNodes();
            loaded = true;
        }
        catch (...)
        {
            if (!m_detached) NotifyException(L"加载节点");
        }
        co_await resume_foreground(lifetime->Dispatcher());
        if (m_detached) co_return;
        m_busy = false;
        SelectProxyButton().IsEnabled(true);
        ProbeButton().IsEnabled(true);
        AutoSwitch().IsEnabled(true);
        if (!loaded && m_nodes.empty()) NoNodes().Text(L"加载失败，请点刷新重试");
    }

    Windows::Foundation::IAsyncAction DynOutboundHomeWidget::LoadNodes()
    {
        auto const lifetime = get_strong();
        auto const res = co_await lifetime->m_sendRequest("list_proxies", nlohmann::json::to_cbor(nullptr));
        co_await resume_background();
        const auto [proxies, revision, policies] = nlohmann::json::from_cbor(res).get<DynOutboundListProxiesRes>();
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
        if (m_detached) co_return;
        m_revision = revision;
        auto doc = nlohmann::json::from_cbor(*m_sharedInfo);
        auto const saved = doc.at("probe").at("options").at("group");
        uint32_t wanted = saved.is_number() ? saved.get<uint32_t>() : 0;
        auto const old = ProbeGroup().SelectedIndex();
        if (old == 0) wanted = 0;
        if (old > 0) wanted = m_groups.at(old - 1);
        auto const &policy = doc.at("probe").at("options").at("policy");
        auto chosen = policy.is_string() ? policy.get<std::string>() : std::string{};
        if (old == 0) chosen.clear();
        if (old > 0) chosen = m_policies.at(old - 1);
        m_loadingGroups = true;
        m_groups.clear();
        m_policies.clear();
        m_kinds.clear();
        ProbeGroup().Items().Clear();
        ProbeGroup().Items().Append(box_value(L"全部节点"));
        int selected = 0;
        for (auto const &item : proxies)
        {
            if (!m_groups.empty() && m_groups.back() == item.group_id) continue;
            m_groups.push_back(item.group_id);
            ProbeGroup().Items().Append(box_value(to_hstring(item.group_name)));
            m_policies.emplace_back();
            m_kinds.emplace_back();
            if (item.group_id == wanted && chosen.empty()) selected = static_cast<int>(m_groups.size());
        }
        for (auto const &item : policies)
        {
            auto const id = item.at("group").get<uint32_t>();
            auto const name = item.at("name").get<std::string>();
            auto const kind = item.at("kind").get<std::string>();
            m_groups.push_back(id);
            m_policies.push_back(name);
            m_kinds.push_back(kind);
            ProbeGroup().Items().Append(box_value(to_hstring(name + " · " + (kind == "load-balance" ? "自动轮询" : kind) + " #" + std::to_string(id))));
            if (id == wanted && chosen == name) selected = static_cast<int>(m_groups.size());
        }
        ProbeGroup().SelectedIndex(selected);
        m_loadingGroups = false;
        SetProbeLabel();
        m_nodes = std::move(models);
        m_keys = std::move(keys);
        UpdateInfo();
        ShowMatches();
    }

    void DynOutboundHomeWidget::ShowMatches()
    {
        auto query = PhoneUi::SearchKey(std::wstring(NodeSearch().Text()));
        std::vector<YtFlowApp::DynOutboundProxyModel> matches;
        for (size_t i = 0; i < m_keys.size(); ++i)
        {
            if (m_keys[i].find(query) != std::wstring::npos) matches.push_back(m_nodes[i]);
        }
        if (SortFast().IsChecked().Value())
        {
            auto rank = [](auto const &model) {
                auto ms = get_self<DynOutboundProxyModel>(model)->Delay();
                return ms > 0 ? ms : (ms == 0 ? 1000000 : 1000001);
            };
            std::stable_sort(matches.begin(), matches.end(), [&](auto const &a, auto const &b) {
                return rank(a) < rank(b);
            });
            m_sorted = true;
        }
        NoNodes().Text(m_nodes.empty() ? L"请先在“节点”中导入链接或订阅" : L"未找到匹配的节点");
        NoNodes().Visibility(matches.empty() ? Visibility::Visible : Visibility::Collapsed);
        ProxyItemGridView().ItemsSource(single_threaded_observable_vector(std::move(matches)));
    }

    void DynOutboundHomeWidget::NodeSearch_TextChanged(IInspectable const &, Controls::TextChangedEventArgs const &)
    {
        if (!m_nodes.empty()) ShowMatches();
    }

    void DynOutboundHomeWidget::Sort_Click(IInspectable const &, RoutedEventArgs const &)
    {
        ShowMatches();
    }

    void DynOutboundHomeWidget::Details_Click(IInspectable const &, RoutedEventArgs const &)
    {
        ProxySelectionView().Visibility(Visibility::Collapsed);
        Diagnostics().Visibility(Visibility::Visible);
    }

    bool DynOutboundHomeWidget::BackToList()
    {
        if (Diagnostics().Visibility() != Visibility::Visible) return false;
        Diagnostics().Visibility(Visibility::Collapsed);
        ProxySelectionView().Visibility(Visibility::Visible);
        return true;
    }

    void DynOutboundHomeWidget::ProxySelectionBackButton_Click(IInspectable const &, RoutedEventArgs const &)
    {
        BackToList();
    }

    fire_and_forget DynOutboundHomeWidget::ProxyItem_Click(IInspectable const &, Controls::ItemClickEventArgs const &args)
    {
        auto const lifetime = get_strong();
        if (m_selecting || m_busy || m_changingLeaf || m_detached) co_return;
        m_selecting = true;
        ProxyItemGridView().IsEnabled(false);
        auto dispatcher = Dispatcher();
        hstring error;
        AutoSwitch().IsEnabled(false);
        try
        {
            auto const proxyIdx = args.ClickedItem().as<DynOutboundProxyModel>()->Idx();
            auto payload = nlohmann::json::array({m_revision, proxyIdx});
            auto const res = co_await lifetime->m_sendRequest("select_checked", nlohmann::json::to_cbor(payload));
            auto const doc = nlohmann::json::from_cbor(res);
            if (doc.is_string()) error = to_hstring(doc.get<std::string>());
            else if (!doc.is_null()) throw hresult_invalid_argument();
        }
        catch (...) { error = L"节点切换未确认，请检查 VPN 状态。"; }
        co_await resume_foreground(dispatcher);
        if (m_detached) co_return;
        if (!error.empty()) NotifyUser(error, L"切换节点失败");
        AutoSwitch().IsEnabled(true);
        m_selecting = false;
        ProxyItemGridView().IsEnabled(true);
    }
}
