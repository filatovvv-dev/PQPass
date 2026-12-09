using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using PQPass.App.Services;
using PQPass.App.Settings;
using PQPass.App.ViewModels;
using PQPass.Core.Vault;
using Windows.Graphics;
using Windows.System;
using WinRT.Interop;

namespace PQPass.App;

public sealed partial class UnlockWindow : Window
{
    private const int WindowWidthDip = 500;
    private const int WindowHeightDip = 420;

    private readonly ISettingsService _settings;
    private bool _focused;

    /// <param name="initialVaultPath">A vault file to pre-fill (from a .kvault file association), or null.</param>
    public UnlockWindow(ISettingsService settings, string? initialVaultPath = null)
    {
        _settings = settings;
        ViewModel = new UnlockViewModel(new WindowDialogs(this), OnUnlocked);
        InitializeComponent();
        if (!string.IsNullOrEmpty(initialVaultPath))
        {
            ViewModel.VaultPath = initialVaultPath;
        }

        ViewModel.PropertyChanged += OnViewModelPropertyChanged;
        Activated += OnFirstActivated;
        ConfigureWindow();
    }

    public UnlockViewModel ViewModel { get; }

    // The session is not disposed here: the main window owns it from now on.
    private void OnUnlocked(VaultSession session, string vaultPath)
    {
        var main = new MainWindow(session, vaultPath, _settings);
        main.Activate();
        Close();
    }

    // PasswordBox.Password cannot be data-bound, so it is copied to the view model here.
    private void MasterPasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        ViewModel.Password = MasterPasswordBox.Password;
    }

    // WinUI 3 has no Button.IsDefault, so Enter in the password box runs the Open command.
    private void MasterPasswordBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter && ViewModel.OpenCommand.CanExecute(null))
        {
            e.Handled = true;
            ViewModel.OpenCommand.Execute(null);
        }
    }

    // The view model clears its password after each attempt; the box must be cleared too.
    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(UnlockViewModel.Password)
            && ViewModel.Password.Length == 0
            && MasterPasswordBox.Password.Length != 0)
        {
            MasterPasswordBox.Password = "";
        }
    }

    // FocusManager.FocusedElement is not available in WinUI 3 XAML, so the focus is set on first activation.
    private void OnFirstActivated(object sender, WindowActivatedEventArgs args)
    {
        if (_focused)
        {
            return;
        }

        _focused = true;
        // Low priority: runs after the layout pass, otherwise the focus bounces to the first tab stop.
        DispatcherQueue.TryEnqueue(
            Microsoft.UI.Dispatching.DispatcherQueuePriority.Low,
            () => MasterPasswordBox.Focus(FocusState.Programmatic));
    }

    // Fixed size (about 500x420 DIP), not resizable, centered on the display.
    private void ConfigureWindow()
    {
        IntPtr hwnd = WindowNative.GetWindowHandle(this);
        AppWindow appWindow = AppWindow.GetFromWindowId(Win32Interop.GetWindowIdFromWindow(hwnd));

        double scale = GetDpiForWindow(hwnd) / 96.0;
        var size = new SizeInt32((int)(WindowWidthDip * scale), (int)(WindowHeightDip * scale));
        appWindow.Resize(size);

        if (appWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
        }

        RectInt32 work = DisplayArea.GetFromWindowId(appWindow.Id, DisplayAreaFallback.Nearest).WorkArea;
        appWindow.Move(new PointInt32(
            work.X + ((work.Width - size.Width) / 2),
            work.Y + ((work.Height - size.Height) / 2)));
    }

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);
}
