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
        void UserControl_Loaded(Windows::Foundation::IInspectable const &sender,
                                Windows::UI::Xaml::RoutedEventArgs const &e);
        fire_and_forget SelectProxyButton_Click(Windows::Foundation::IInspectable const &sender,
                                                Windows::UI::Xaml::RoutedEventArgs const &e);
        void ProxySelectionBackButton_Click(Windows::Foundation::IInspectable const &sender,
                                            Windows::UI::Xaml::RoutedEventArgs const &e);
        fire_and_forget ProxyItem_Click(Windows::Foundation::IInspectable const &,
                                        Windows::UI::Xaml::Controls::ItemClickEventArgs const &args);
        void NodeSearch_TextChanged(Windows::Foundation::IInspectable const &,
                                     Windows::UI::Xaml::Controls::TextChangedEventArgs const &);
        void UpdateInfo();

      private:
        void ShowMatches();
        void ClosePicker();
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
