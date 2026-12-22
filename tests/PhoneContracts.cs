// Compile only against Windows 10 SDK 15063. No phone runtime or UI is started.
using System;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.ViewManagement;
using Windows.Foundation;
public static class PhoneContracts {
    public static void Bind(Grid root, Pivot tabs, Window window, CommandBar bar, TextBlock text, StackPanel panel) {
        var view = ApplicationView.GetForCurrentView();
        view.SetDesiredBoundsMode(ApplicationViewBoundsMode.UseVisible);
        view.VisibleBoundsChanged += (v, e) => { var b = v.VisibleBounds; };
        root.SizeChanged += (s,e) => {};
        window.Activated += (s,e) => {};
        var p = root.TransformToVisual(null).TransformPoint(new Point(0,0));
        root.Padding = new Thickness(p.X,p.Y,0,0);
        panel.BorderThickness = new Thickness(1);
        panel.Padding = new Thickness(1);
        var page = new PivotItem { Header = "nodes", Margin = new Thickness(0) };
        tabs.Items.Insert(1,page);
        tabs.SelectedItem = page;
        bar.IsDynamicOverflowEnabled = true;
        var buttons = new [] {Symbol.Library, Symbol.Add, Symbol.Import, Symbol.Refresh};
        text.MaxLines = 2;
    }
}
