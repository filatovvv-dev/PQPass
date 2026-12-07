using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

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
        Application.Start(callbackParams =>
        {
            var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
            SynchronizationContext.SetSynchronizationContext(context);
            _ = new App();
        });
    }
}
