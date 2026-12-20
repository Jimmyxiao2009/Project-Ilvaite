#pragma once
#include <chrono>
#include <string>
#include <winrt/Windows.Data.Xml.Dom.h>
#include <winrt/Windows.Networking.Vpn.h>
#include <winrt/Windows.UI.Notifications.h>

namespace winrt::YtFlowApp::implementation::IlvaiteTile
{
    using Status = Windows::Networking::Vpn::VpnManagementConnectionStatus;
    // Both callers run on the XAML dispatcher. Never publish an endpoint or a profile name.
    inline Status current = Status::Disconnected;
    inline std::chrono::steady_clock::time_point last{};

    inline void Publish(std::wstring const &line, std::wstring const &traffic = {}) noexcept
    {
        try
        {
            using namespace Windows::UI::Notifications;
            auto updater = TileUpdateManager::CreateTileUpdaterForApplication();
            if (line.empty())
            {
                updater.Clear();
                return;
            }
            std::wstring xml = L"<tile><visual>";
            for (auto size : { L"TileMedium", L"TileWide", L"TileLarge" })
            {
                xml += L"<binding template='";
                xml += size;
                xml += L"'><text hint-style='subtitle'>" + line + L"</text>";
                if (!traffic.empty()) xml += L"<text hint-style='caption' hint-wrap='true'>" + traffic + L"</text>";
                xml += L"</binding>";
            }
            Windows::Data::Xml::Dom::XmlDocument doc;
            doc.LoadXml(hstring{xml + L"</visual></tile>"});
            TileNotification notification{doc};
            notification.ExpirationTime(winrt::box_value(winrt::clock::now() + std::chrono::minutes(2))
                .as<Windows::Foundation::IReference<Windows::Foundation::DateTime>>());
            updater.Update(notification);
        }
        catch (winrt::hresult_error const &) { /* Tile notifications can be disabled by the OS. */ }
    }
    inline void State(Status state)
    {
        current = state;
        last = {};
        if (state == Status::Connected) Publish(L"VPN connected");
        else if (state == Status::Connecting) Publish(L"Connecting");
        else if (state == Status::Disconnecting) Publish(L"Disconnecting");
        else Publish(L"");
    }
    inline void Traffic(uint64_t up, uint64_t down)
    {
        auto now = std::chrono::steady_clock::now();
        if (current != Status::Connected || now - last < std::chrono::seconds(30)) return;
        last = now;
        Publish(L"VPN connected", L"\u2191 " + std::to_wstring(up / 1024) + L" KiB  \u2193 " +
                std::to_wstring(down / 1024) + L" KiB");
    }
}
