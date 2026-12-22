#include "pch.h"
#include "MainPage.h"
#include "HomePage.h"
#include "MainPage.g.cpp"

#include "ConnectionState.h"
#include "WinrtScheduler.h"

#include "PhoneUi.h"
#include <winrt/Windows.UI.ViewManagement.h>

using namespace std::chrono_literals;
using namespace winrt;
using namespace Windows::UI::Xaml;
using namespace Media;
using Windows::UI::Colors;
using Windows::UI::ViewManagement::ApplicationView;
using Controls::TextBlock;
namespace muxc = Microsoft::UI::Xaml::Controls;

namespace winrt::YtFlowApp::implementation
{
    std::vector<std::pair<std::wstring, Interop::TypeName>> MainPage::m_pages = {
        {L"home", xaml_typename<YtFlowApp::HomePage>()},
        {L"library", xaml_typename<LibraryPage>()},
        {L"about", xaml_typename<AboutPage>()}};

    MainPage::MainPage()
    {
        InitializeComponent();
    }

    void MainPage::Page_Loaded(IInspectable const &, RoutedEventArgs const &)
    {
        ApplicationView::GetForCurrentView().SetDesiredBoundsMode(
            Windows::UI::ViewManagement::ApplicationViewBoundsMode::UseVisible);
        UpdateViewport();
    }

    void MainPage::UpdateViewport()
    {
        auto root = Viewport();
        if (!root || !root.ActualWidth() || !root.ActualHeight()) return;
        auto const visible = ApplicationView::GetForCurrentView().VisibleBounds();
        if (visible.Width <= 0 || visible.Height <= 0) return;
        auto const origin = root.TransformToVisual(nullptr).TransformPoint(Windows::Foundation::Point{0, 0});
        auto const gap = PhoneUi::SafeArea(root.ActualWidth(), root.ActualHeight(),
            visible.X - origin.X, visible.Y - origin.Y, visible.Width, visible.Height);
        auto const old = root.Padding();
        if (old.Left != gap.left || old.Top != gap.top || old.Right != gap.right || old.Bottom != gap.bottom)
            root.Padding(Thickness{gap.left, gap.top, gap.right, gap.bottom});
    }

    void MainPage::NavigationViewControl_Loaded(IInspectable const & /* sender */, RoutedEventArgs const & /* e */)
    {
        if (m_listening) return;
        m_listening = true;
        auto refresh = [weak = get_weak()](auto const &, auto const &) {
            if (auto self = weak.get()) self->UpdateViewport();
        };
        m_bounds = ApplicationView::GetForCurrentView().VisibleBoundsChanged(refresh);
        m_size = Viewport().SizeChanged(refresh);
        m_activation = Window::Current().Activated(refresh);
        UpdateViewport();
        // SelectionChanged can be skipped when the first item is already selected.
        if (!ContentFrame().Content())
            ContentFrame().Navigate(xaml_typename<YtFlowApp::HomePage>());

        m_key = Window::Current().CoreWindow().Dispatcher().AcceleratorKeyActivated(
            {this, &MainPage::CoreDispatcher_AcceleratorKeyActivated});

        m_pointer = Window::Current().CoreWindow().PointerPressed(
            {this, &MainPage::CoreWindow_PointerPressed});

        m_back = Windows::UI::Core::SystemNavigationManager::GetForCurrentView().BackRequested(
            {this, &MainPage::System_BackRequested});

        SubscribeConnectionChanges();
    }
    void MainPage::NavigationViewControl_Unloaded(IInspectable const & /* sender */, RoutedEventArgs const & /* e */)
    {
        if (!m_listening) return;
        m_listening = false;
        ApplicationView::GetForCurrentView().VisibleBoundsChanged(m_bounds);
        Viewport().SizeChanged(m_size);
        Window::Current().Activated(m_activation);
        Window::Current().CoreWindow().Dispatcher().AcceleratorKeyActivated(m_key);
        Window::Current().CoreWindow().PointerPressed(m_pointer);
        Windows::UI::Core::SystemNavigationManager::GetForCurrentView().BackRequested(m_back);
        UnsubscribeConnectionChanges();
    }

    void MainPage::NavView_SelectionChanged(muxc::NavigationView const & /* sender */,
                                            muxc::NavigationViewSelectionChangedEventArgs const &args)
    {
        if (args.SelectedItemContainer())
        {
            NavView_Navigate(winrt::unbox_value_or<hstring>(args.SelectedItemContainer().Tag(), L"").c_str(),
                             args.RecommendedNavigationTransitionInfo());
        }
    }

    void MainPage::NavView_Navigate(std::wstring navItemTag,
                                    Animation::NavigationTransitionInfo const &transitionInfo)
    {
        Interop::TypeName pageTypeName;
        for (auto &&eachPage : m_pages)
        {
            if (eachPage.first == navItemTag)
            {
                pageTypeName = eachPage.second;
                break;
            }
        }
        // Get the page type before navigation so you can prevent duplicate
        // entries in the backstack.
        Interop::TypeName preNavPageType = ContentFrame().CurrentSourcePageType();

        if (preNavPageType.Name == xaml_typename<FirstTimePage>().Name)
        {
            // Not allowed to skip first time page
            return;
        }

        // Navigate only if the selected page isn't currently loaded.
        if (pageTypeName.Name != L"" && preNavPageType.Name != pageTypeName.Name)
        {
            ContentFrame().Navigate(pageTypeName, nullptr, transitionInfo);
        }
    }

    void MainPage::NavView_BackRequested(muxc::NavigationView const & /* sender */,
                                         muxc::NavigationViewBackRequestedEventArgs const & /* args */)
    {
        TryGoBack();
    }

    void MainPage::CoreDispatcher_AcceleratorKeyActivated(CoreDispatcher const & /* sender */,
                                                          Windows::UI::Core::AcceleratorKeyEventArgs const &args)
    {
        // When Alt+Left are pressed navigate back
        if (args.EventType() == Windows::UI::Core::CoreAcceleratorKeyEventType::SystemKeyDown &&
            args.VirtualKey() == Windows::System::VirtualKey::Left && args.KeyStatus().IsMenuKeyDown && !args.Handled())
        {
            args.Handled(TryGoBack());
        }
    }

    void MainPage::CoreWindow_PointerPressed(Windows::UI::Core::CoreWindow const & /* sender */,
                                             Windows::UI::Core::PointerEventArgs const &args)
    {
        // Handle mouse back button.
        if (args.CurrentPoint().Properties().IsXButton1Pressed())
        {
            args.Handled(TryGoBack());
        }
    }

    void MainPage::System_BackRequested(Windows::Foundation::IInspectable const & /* sender */,
                                        Windows::UI::Core::BackRequestedEventArgs const &args)
    {
        if (!args.Handled())
        {
            args.Handled(TryGoBack());
        }
    }

    bool MainPage::TryGoBack()
    {
        if (NavigationViewControl().IsPaneOpen())
        {
            NavigationViewControl().IsPaneOpen(false);
            return true;
        }
        if (auto home = ContentFrame().Content().try_as<YtFlowApp::HomePage>())
            if (get_self<HomePage>(home)->BackToOverview()) return true;
        if (!ContentFrame().CanGoBack())
            return false;
        Interop::TypeName preNavPageType = ContentFrame().CurrentSourcePageType();
        if (preNavPageType.Name == xaml_typename<FirstTimePage>().Name)
        {
            // Not allowed to skip first time page
            return false;
        }

        ContentFrame().GoBack();
        return true;
    }

    void MainPage::SubscribeConnectionChanges()
    {
        auto weak = get_weak();
        m_connStatusChangeSubscription =
            rxcpp::observable<>::interval(500ms, rxcpp::observe_on_event_loop())
                .observe_on(ObserveOnDispatcher())
                .filter([](auto) { return ConnectionState::Instance.has_value(); })
                .first()
                .flat_map([](auto) { return ConnectionState::Instance->Watch(); })
                .subscribe([=](auto e) {
                    if (auto self{weak.get()})
                    {
                        TextBlock content{nullptr};
                        if (!e)
                        {
                            self->AppConnectedStatePlaceholder().Content(nullptr);
                            return;
                        }
                        switch (*e)
                        {
                        case VpnManagementConnectionStatus::Disconnected:
                            self->AppConnectedStatePlaceholder().Content(nullptr);
                            break;
                        case VpnManagementConnectionStatus::Connected:
                            content = std::move(TextBlock{});
                            content.Style(self->AppConnectedStateStyle());
                            self->AppConnectedStatePlaceholder().Content(std::move(content));
                            break;
                        default:
                            break;
                        }
                    }
                });
    }
    void MainPage::UnsubscribeConnectionChanges()
    {
        m_connStatusChangeSubscription.unsubscribe();
    }

    void MainPage::ContentFrame_Navigated(IInspectable const &, Navigation::NavigationEventArgs const &e)
    {
        auto const sourcePageName = std::move(e.SourcePageType().Name);
        std::optional<std::reference_wrapper<std::wstring const>> pageTag;
        for (auto const &[tag, page] : m_pages)
        {
            if (sourcePageName == page.Name)
            {
                pageTag = std::make_optional(std::ref(tag));
                break;
            }
        }
        if (!pageTag.has_value())
        {
            return;
        }
        for (auto const menuObj : NavigationViewControl().MenuItems())
        {
            auto const menuItem = menuObj.try_as<muxc::NavigationViewItem>();
            if (menuItem == nullptr)
            {
                continue;
            }
            if (menuItem.Tag().try_as<hstring>() == pageTag.value())
            {
                NavigationViewControl().SelectedItem(menuObj);
                break;
            }
        }
    }

}
