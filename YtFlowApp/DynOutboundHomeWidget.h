#pragma once

#include "DynOutboundHomeWidget.g.h"

namespace winrt::YtFlowApp::implementation
{
    struct DynOutboundHomeWidget : DynOutboundHomeWidgetT<DynOutboundHomeWidget>
    {
        using RequestSender =
            std::function<concurrency::task<std::vector<uint8_t>>(std::string_view, std::vector<uint8_t>)>;

        DynOutboundHomeWidget()
        {
            // Xaml objects should not call InitializeComponent during construction.
            // See https://github.com/microsoft/cppwinrt/tree/master/nuget#initializecomponent
        }
        DynOutboundHomeWidget(hstring pluginName, std::shared_ptr<std::vector<uint8_t>> sharedInfo,
                              RequestSender sendRequest);
        void CurrentProbe_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void Probe_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void AutoSwitch_Toggled(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        fire_and_forget SelectProxyButton_Click(Windows::Foundation::IInspectable const &sender,
                                                Windows::UI::Xaml::RoutedEventArgs const &e);
        void ProxySelectionBackButton_Click(Windows::Foundation::IInspectable const &sender,
                                            Windows::UI::Xaml::RoutedEventArgs const &e);
        fire_and_forget ProxyItem_Click(Windows::Foundation::IInspectable const &,
                                        Windows::UI::Xaml::Controls::ItemClickEventArgs const &args);
        void NodeSearch_TextChanged(Windows::Foundation::IInspectable const &,
                                     Windows::UI::Xaml::Controls::TextChangedEventArgs const &);
        weak_ref<Windows::UI::Xaml::Controls::TextBlock> m_summary;
        bool BackToList();
        void Details_Click(IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void Sort_Click(IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void Detach() { m_detached = true; m_summary = decltype(m_summary){}; }
        void UpdateInfo();
        void Leaf_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        fire_and_forget ReviewBatch_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void ReviewLeaf_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void ImportLeaf_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void RemoveLeaf_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void Log_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void RefreshLog_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void ClearLog_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void CopyLog_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);

      private:
        bool m_detached{}, m_settingsLoaded{};
        uint32_t m_revision{};
        std::vector<uint32_t> m_groups;
        std::vector<std::string> m_policies;
        std::vector<std::string> m_kinds;
        bool m_loadingGroups{};
        void SetProbeLabel();
        bool m_hasSelection{};
        fire_and_forget ReadLog(bool clear);
        bool m_reading{};
        hstring m_leafKey;
        bool m_changingLeaf{};
        uint32_t m_pinCount{};
        fire_and_forget ChangeLeaf(bool remove, bool review = false);
        concurrency::task<std::vector<uint8_t>> ReadCandidate(hstring const &key);
        void ShowMatches();
        Windows::Foundation::IAsyncAction LoadNodes();
        fire_and_forget RunProbe(bool stop, bool automatic, bool current = false);
        bool m_busy{}, m_running{}, m_syncing{}, m_offerAfterProbe{};
        uint64_t m_previousRound{};
        bool m_sorted{}, m_initialLoad{};
        std::vector<YtFlowApp::DynOutboundProxyModel> m_nodes;
        std::vector<std::wstring> m_keys;
        bool m_selecting{};
        hstring m_pluginName;
        std::shared_ptr<std::vector<uint8_t>> m_sharedInfo;
        RequestSender m_sendRequest;
    };
}

namespace winrt::YtFlowApp::factory_implementation
{
    struct DynOutboundHomeWidget : DynOutboundHomeWidgetT<DynOutboundHomeWidget, implementation::DynOutboundHomeWidget>
    {
    };
}
