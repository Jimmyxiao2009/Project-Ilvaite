#include "pch.h"
#include "DynOutboundProxyModel.h"
#include "DynOutboundProxyModel.g.cpp"

namespace winrt::YtFlowApp::implementation
{
    hstring DynOutboundProxyModel::Name() const
    {
        return m_name;
    }
    void DynOutboundProxyModel::SetLatency(int ms, bool running)
    {
        auto const pending = running && ms == 0;
        if (m_ms == ms && m_pending == pending) return;
        m_ms = ms;
        m_pending = pending;
        if (ms > 0) m_latency = to_hstring(ms) + L" ms";
        else if (ms == -2) m_latency = L"待核对证书";
        else m_latency = ms < 0 ? L"失败" : (pending ? L"等待" : L"");
        m_propertyChanged(*this, Windows::UI::Xaml::Data::PropertyChangedEventArgs(L"Latency"));
    }

    hstring DynOutboundProxyModel::GroupName() const
    {
        return m_groupName;
    }
    uint32_t DynOutboundProxyModel::Idx() const
    {
        return m_idx;
    }

    event_token DynOutboundProxyModel::PropertyChanged(
        Windows::UI::Xaml::Data::PropertyChangedEventHandler const &handler)
    {
        return m_propertyChanged.add(handler);
    }
    void DynOutboundProxyModel::PropertyChanged(event_token const &token) noexcept
    {
        m_propertyChanged.remove(token);
    }
}
