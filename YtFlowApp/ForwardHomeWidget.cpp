#include "pch.h"
#include "ForwardHomeWidget.h"
#include "LiveTile.h"
#include "PhoneUi.h"
#if __has_include("ForwardHomeWidget.g.cpp")
#include "ForwardHomeWidget.g.cpp"
#endif

#include "Rx.h"
#include "UI.h"
#include "WinrtScheduler.h"

using namespace winrt;
using namespace Windows::UI::Xaml;

namespace winrt::YtFlowApp::implementation
{
    ForwardHomeWidget::ForwardHomeWidget(hstring pluginName, std::shared_ptr<std::vector<uint8_t>> sharedInfo)
        : m_sharedInfo(std::move(sharedInfo))
    {
        InitializeComponent();

        if (pluginName == L"proxy-forward") pluginName = L"代理流量";
        else if (pluginName == L"direct-forward") pluginName = L"直连流量";
        PluginNameText().Text(pluginName);
    }

    void ForwardHomeWidget::UpdateInfo()
    {
        try
        {
            nlohmann::json doc = nlohmann::json::from_cbor(*m_sharedInfo);
            ForwardStatSnapshot snapshot{.uplink_written = doc.at("uplink_written"),
                                         .downlink_written = doc.at("downlink_written"),
                                         .tcp_connections = doc.at("tcp_connection_count"),
                                         .udp_sessions = doc.at("udp_session_count")};
            m_lastStat = snapshot;
        }
        catch (...)
        {
            NotifyException(L"Updating Forward");
        }
    }
    void ForwardHomeWidget::UserControl_Loaded(IInspectable const &, RoutedEventArgs const &)
    {
        using namespace std::literals::chrono_literals;

        auto const weak{get_weak()};
        auto lastTimestamp = std::make_shared<std::chrono::steady_clock::time_point>(std::chrono::steady_clock::now());
        auto lastStat = std::make_shared<ForwardStatSnapshot>(m_lastStat);
        auto const focus${ObserveApplicationLeavingBackground()};
        auto const unfocus${ObserveApplicationEnteredBackground()};
        m_renderStat$.unsubscribe();
        m_firstRender = true;
        m_renderStat$ =
            focus$.start_with(true)
                .flat_map([=](auto) {
                    auto const self{weak.get()};
                    if (!self)
                    {
                        throw std::runtime_error("Cannot subscribe when ForwardHomeWidget disposed");
                    }
                    return rxcpp::observable<>::interval(1s)
                        .map([](auto) { return true; })
                        .subscribe_on(ObserveOnWinrtThreadPool())
                        .take_until(unfocus$);
                })
                .subscribe_on(ObserveOnWinrtThreadPool())
                .observe_on(ObserveOnDispatcher())
                .subscribe(
                    [weak, lastTimestamp, lastStat](auto) {
                        auto const self{weak.get()};
                        if (!self)
                        {
                            return;
                        }

                        auto const now = std::chrono::steady_clock::now();
                        if (now == *lastTimestamp)
                        {
                            return;
                        }

                        try
                        {
                            auto &first = self->m_firstRender;
                            auto &active = self->m_rateVisible;
                            auto const &stat = self->m_lastStat;
                            IlvaiteTile::Traffic(stat.uplink_written, stat.downlink_written);
                            auto const elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                now - *lastTimestamp).count();
                            auto const up = PhoneUi::Rate(stat.uplink_written, lastStat->uplink_written, elapsed);
                            auto const down = PhoneUi::Rate(stat.downlink_written, lastStat->downlink_written, elapsed);
                            if (first || stat.tcp_connections != lastStat->tcp_connections)
                                self->TcpCountText().Text(to_hstring(stat.tcp_connections));
                            if (first || stat.udp_sessions != lastStat->udp_sessions)
                                self->UdpCountText().Text(to_hstring(stat.udp_sessions));
                            if (first || stat.uplink_written != lastStat->uplink_written)
                                self->UpTotalText().Text(hstring{L"累计 "} + HumanizeByte(stat.uplink_written));
                            if (first || stat.downlink_written != lastStat->downlink_written)
                                self->DownTotalText().Text(hstring{L"累计 "} + HumanizeByte(stat.downlink_written));
                            if (active || up || down || first)
                            {
                                self->UplinkText().Text(HumanizeByteSpeed(up));
                                self->DownlinkText().Text(HumanizeByteSpeed(down));
                            }
                            first = false;
                            active = up || down;
                            *lastStat = stat;
                            *lastTimestamp = now;
                        }
                        catch (...)
                        {
                            NotifyException(L"ForwardHomeWidget Stat subscribe:");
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
                            NotifyException(L"ForwardHomeWidget Stat subscribe error");
                        }
                    });
    }

    void ForwardHomeWidget::UserControl_Unloaded(IInspectable const &, RoutedEventArgs const &)
    {
        m_renderStat$.unsubscribe();
    }
}
