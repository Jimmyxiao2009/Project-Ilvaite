#pragma once
#include <chrono>
#include <string>
#include <winrt/Windows.Data.Xml.Dom.h>
#include "PhoneStatus.h"
#include <winrt/Windows.UI.Notifications.h>

namespace winrt::YtFlowApp::implementation::IlvaiteTile
{
    using Status = PhoneUi::Home::View;
    // Both callers run on the XAML dispatcher. Never publish an endpoint or a profile name.
    inline Status current = Status::Profiles;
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
        if (state == Status::Overview) Publish(L"代理内核运行中");
        else if (state == Status::Starting) Publish(L"正在连接");
        else if (state == Status::Stopping) Publish(L"正在断开");
        else Publish(L"");
    }
    inline void Traffic(uint64_t up, uint64_t down)
    {
        auto now = std::chrono::steady_clock::now();
        if (current != Status::Overview || now - last < std::chrono::seconds(30)) return;
        last = now;
        Publish(L"代理内核运行中", L"\u2191 " + std::to_wstring(up / 1024) + L" KiB  \u2193 " +
                std::to_wstring(down / 1024) + L" KiB");
    }
}
