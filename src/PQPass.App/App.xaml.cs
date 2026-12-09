using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.Windows.AppLifecycle;
using PQPass.App.Settings;
using Windows.ApplicationModel.Activation;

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

        _window = new UnlockWindow(settings, GetActivatedVaultPath());
        _window.Activate();
    }

    // When Windows starts the app for a .kvault file (FileTypeAssociation), the file arrives as the activation
    // argument. The path only pre-fills the unlock window: the vault is still checked and needs the master password.
    private static string? GetActivatedVaultPath()
    {
        try
        {
            AppActivationArguments activation = AppInstance.GetCurrent().GetActivatedEventArgs();
            if (activation.Kind == ExtendedActivationKind.File
                && activation.Data is IFileActivatedEventArgs fileArgs
                && fileArgs.Files.Count > 0)
            {
                string path = fileArgs.Files[0].Path;
                return path.Length > 0 ? path : null;
            }
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException)
        {
            // Not activated through a file (or no activation data): the window simply starts empty.
        }

        return null;
    }
}
