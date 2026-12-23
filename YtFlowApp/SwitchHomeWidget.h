#pragma once

#include "SwitchHomeWidget.g.h"
#include <optional>

namespace winrt::YtFlowApp::implementation
{
    struct SwitchHomeWidget : SwitchHomeWidgetT<SwitchHomeWidget>
    {
        using RequestSender =
            std::function<concurrency::task<std::vector<uint8_t>>(std::string_view, std::vector<uint8_t>)>;
        struct SwitchChoice
        {
            std::string name;
            std::string description;
        };
        struct SwitchInfo
        {
            std::vector<SwitchChoice> choices;
            uint32_t current{};
        };
        SwitchHomeWidget();
        SwitchHomeWidget(hstring pluginName, std::shared_ptr<std::vector<uint8_t>> sharedInfo,
                         RequestSender sendRequest);

        weak_ref<Windows::UI::Xaml::Controls::TextBlock> m_summary;
        fire_and_forget Choose(uint32_t index);
        void Render(uint32_t index);
        void Detach() { m_detached = true; m_summary = decltype(m_summary){}; }
        void UpdateInfo();

      private:
        bool m_detached{};
        hstring m_name;
        uint32_t m_current{};
        bool m_busy{};
        std::optional<uint32_t> m_observed;
        std::vector<hstring> m_labels;
        std::shared_ptr<std::vector<uint8_t>> m_sharedInfo;
        RequestSender m_sendRequest;
    };

    NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(SwitchHomeWidget::SwitchChoice, name, description);
    NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(SwitchHomeWidget::SwitchInfo, choices, current);
}

namespace winrt::YtFlowApp::factory_implementation
{
    struct SwitchHomeWidget : SwitchHomeWidgetT<SwitchHomeWidget, implementation::SwitchHomeWidget>
    {
    };
}
