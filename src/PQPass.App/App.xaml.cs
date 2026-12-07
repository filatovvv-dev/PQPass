using Microsoft.UI.Xaml;

namespace PQPass.App;

/// <summary>Application entry. Creates and activates the unlock window; there is no navigation yet (task 005a).</summary>
public partial class App : Application
{
    private Window? _window;

    public App()
    {
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _window = new UnlockWindow();
        _window.Activate();
    }
}
