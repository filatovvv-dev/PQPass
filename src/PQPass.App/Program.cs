using Microsoft.UI.Dispatching;
using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.Windows.AppLifecycle;

namespace PQPass.App;

/// <summary>
/// Explicit entry point for an unpackaged WinUI 3 app. The XAML-generated Main is disabled
/// (DISABLE_XAML_GENERATED_MAIN) because it only works for packaged apps.
/// </summary>
public static class Program
{
    [STAThread]
    public static void Main()
    {
        WinRT.ComWrappersSupport.InitializeComWrappers();

        // Only one instance runs at a time: a second one tells the user and exits before any UI is created.
        AppInstance instance = AppInstance.FindOrRegisterForKey("PQPass");
        if (!instance.IsCurrent)
        {
            _ = MessageBoxW(IntPtr.Zero, "PQPass уже запущен.", "PQPass", MbOk | MbIconInformation);
            return;
        }

        // Windows starts "PQPass.App.exe <file>" for a double-clicked .kvault; the path only pre-fills the unlock window.
        string? initialFile = GetInitialFile(Environment.GetCommandLineArgs());

        Application.Start(callbackParams =>
        {
            var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
            SynchronizationContext.SetSynchronizationContext(context);
            _ = new App(initialFile);
        });
    }

    // The first argument is the executable itself; the first later argument that is an existing file wins.
    private static string? GetInitialFile(string[] commandLineArgs)
    {
        foreach (string arg in commandLineArgs.Skip(1))
        {
            if (File.Exists(arg))
            {
                return Path.GetFullPath(arg);
            }
        }

        return null;
    }

    private const uint MbOk = 0x0;
    private const uint MbIconInformation = 0x40;

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);
}
