using Microsoft.UI.Xaml;
using PQPass.App.Settings;

namespace PQPass.App;

/// <summary>Application entry. Creates and activates the unlock window; there is no navigation yet (task 005a).</summary>
public partial class App : Application
{
    private readonly string? _initialFile;
    private Window? _window;

    /// <param name="initialFile">A vault path from the command line (file association), or null.</param>
    public App(string? initialFile)
    {
        _initialFile = initialFile;
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        // A missing or damaged settings file gives the defaults; it never stops the app.
        var settings = new FileSettingsService();
        settings.Load();

        _window = new UnlockWindow(settings, _initialFile);
        _window.Activate();
    }
}
