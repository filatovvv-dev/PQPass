using Microsoft.UI.Xaml;
using PQPass.App.Settings;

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
        // A missing or damaged settings file gives the defaults; it never stops the app.
        var settings = new FileSettingsService();
        settings.Load();

        _window = new UnlockWindow(settings);
        _window.Activate();
    }
}
