#include "pch.h"
#include "HomePage.h"
#include "LiveTile.h"
#include "CoreRpc.h"
#include "Rx.h"
#include "UI.h"

namespace winrt::YtFlowApp::implementation
{
    using namespace std::literals::chrono_literals;

    void HomePage::ResetRpc()
    {
        m_session.Reset();
        if (auto rpc = std::exchange(m_rpc, nullptr)) rpc->Close();
        m_hashes.reset();
        ClearWidgets();
    }

    void HomePage::StopRpc()
    {
        ++m_hintVersion;
        m_refreshPluginStatus$.unsubscribe();
        if (m_pollTimer) m_pollTimer.Stop();
        m_pollTimer = nullptr;
        ResetRpc();
    }

    void HomePage::SubscribeRefreshPluginStatus()
    {
        StopRpc();
        Windows::UI::Xaml::DispatcherTimer timer;
        m_pollTimer = timer;
        timer.Interval(1s);
        timer.Tick([weak = get_weak()](auto const &sender, auto const &) {
            if (auto self = weak.get(); self && self->m_pollTimer == sender) self->TickRpc();
        });
        m_refreshPluginStatus$ = rxcpp::composite_subscription{};
        m_refreshPluginStatus$.add(ObserveApplicationEnteredBackground().subscribe([weak = get_weak(), timer](bool) {
            if (auto self = weak.get(); self && self->m_pollTimer == timer)
            {
                timer.Stop();
                self->ResetRpc();
            }
        }));
        m_refreshPluginStatus$.add(ObserveApplicationLeavingBackground().subscribe([weak = get_weak(), timer](bool) {
            if (auto self = weak.get(); self && self->m_pollTimer == timer)
            {
                timer.Start();
                self->TickRpc();
            }
        }));
        timer.Start();
        TickRpc();
    }

    void HomePage::CoreUnavailable()
    {
        bool const overview = m_home.view == PhoneUi::Home::View::Overview;
        if (m_home.CoreFailed())
        {
            ResetRpc();
            VpnState().Text(L"暂时无法打开概览，正在重试…");
            return;
        }
        StopRpc();
        if (overview)
        {
            RenderHome();
            ProfileHint().Text(L"无法打开内核概览。请在系统设置中确认 VPN，或点下方“…”重试或断开。");
        }
    }

    void HomePage::TickRpc()
    {
        if (m_session.TimedOut())
        {
            CoreUnavailable();
            return;
        }
        if (!m_session.Busy()) PollRpc();
    }

    fire_and_forget HomePage::PollRpc()
    {
        auto lifetime = get_strong();
        auto dispatcher = Dispatcher();
        auto const epoch = m_session.generation;
        auto const revision = m_session.revision;
        m_session.polling = true;
        m_session.ticks = 0;
        std::vector<RpcPluginInfo> info;
        bool failed = false;
        try
        {
            if (!m_rpc)
            {
                m_hashes = std::make_shared<std::map<uint32_t, uint32_t>>();
                m_rpc = std::make_shared<CoreRpc>();
            }
            auto rpc = m_rpc;
            auto hashes = m_hashes;
            if (!m_session.connected) co_await rpc->Connect();
            if (rpc->Closed()) co_return;
            info = co_await rpc->CollectAllPluginInfo(hashes);
        }
        catch (...) { failed = true; }
        co_await resume_foreground(dispatcher);
        if (epoch != m_session.generation) co_return;
        m_session.polling = false;
        if (failed)
        {
            CoreUnavailable();
            co_return;
        }
        if (!m_session.CanApply(epoch, revision)) co_return;
        bool const first = !m_session.connected;
        m_session.connected = true;
        if (m_home.CoreReady()) RenderHome();
        if (first) IlvaiteTile::State(PhoneUi::Home::View::Overview);
        VpnState().Text(L"代理内核运行中");
        for (auto const &plugin : info)
        {
            try
            {
                auto it = m_widgets.find(plugin.id);
                if (it == m_widgets.end())
                {
                    auto handle = CreateWidgetHandle(plugin);
                    if (!handle) continue;
                    it = m_widgets.emplace(plugin.id, std::move(*handle)).first;
                }
                *it->second.info = plugin.info;
                if (auto widget = it->second.widget.get())
                {
                    widget.UpdateInfo();
                    (*m_hashes)[plugin.id] = plugin.hashcode;
                }
            }
            catch (...)
            {
                m_hashes->erase(plugin.id);
                VpnState().Text(L"插件状态读取失败，正在重试…");
            }
        }
    }
}
