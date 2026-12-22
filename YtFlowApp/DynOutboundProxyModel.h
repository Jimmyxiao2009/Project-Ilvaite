#pragma once
#include "DynOutboundProxyModel.g.h"

namespace winrt::YtFlowApp::implementation
{
    struct DynOutboundProxyModel : DynOutboundProxyModelT<DynOutboundProxyModel>
    {
        DynOutboundProxyModel() = default;
        DynOutboundProxyModel(uint32_t idx, hstring name, hstring groupName)
            : m_idx(idx), m_name(std::move(name)), m_groupName(std::move(groupName))
        {
        }

        hstring Name() const;
        Windows::UI::Xaml::Visibility MarkerVisibility() const
        {
            using Windows::UI::Xaml::Visibility;
            return m_current ? Visibility::Visible : Visibility::Collapsed;
        }
        void SetCurrent(bool value)
        {
            if (value == m_current) return;
            m_current = value;
            m_propertyChanged(*this, Windows::UI::Xaml::Data::PropertyChangedEventArgs(L"MarkerVisibility"));
        }
        int Delay() const { return m_ms; }
        hstring Latency() const { return m_latency; }
        void SetLatency(int ms, bool running);
        hstring GroupName() const;
        uint32_t Idx() const;
        event_token PropertyChanged(Windows::UI::Xaml::Data::PropertyChangedEventHandler const &handler);
        void PropertyChanged(event_token const &token) noexcept;

      private:
        uint32_t m_idx;
        hstring m_name;
        hstring m_latency;
        int m_ms{};
        bool m_pending{}, m_current{};
        hstring m_groupName;
        event<Windows::UI::Xaml::Data::PropertyChangedEventHandler> m_propertyChanged;
    };
}
namespace winrt::YtFlowApp::factory_implementation
{
    struct DynOutboundProxyModel : DynOutboundProxyModelT<DynOutboundProxyModel, implementation::DynOutboundProxyModel>
    {
    };
}
