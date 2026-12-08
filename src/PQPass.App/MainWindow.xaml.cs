using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using PQPass.App.Services;
using PQPass.App.ViewModels;
using PQPass.Core.Vault;
using Windows.Graphics;
using WinRT.Interop;

namespace PQPass.App;

/// <summary>The main window. It owns the <see cref="VaultSession"/> and disposes it after the window is closed.</summary>
public sealed partial class MainWindow : Window
{
    private const int WindowWidthDip = 900;
    private const int WindowHeightDip = 600;

    private readonly VaultSession _session;
    private readonly WinClipboardService _clipboard;
    private bool _allowClose;
    private bool _isConfirmingClose;

    /// <param name="session">The unlocked session. The window takes ownership.</param>
    /// <param name="vaultPath">The vault file, shown in the title.</param>
    public MainWindow(VaultSession session, string vaultPath)
    {
        _session = session;

        // Dialogs are bound to the window they belong to, so this window creates its own service.
        _clipboard = new WinClipboardService(DispatcherQueue);
        ViewModel = new MainViewModel(session, new WindowDialogs(this), _clipboard, vaultPath);
        InitializeComponent();
        Title = ViewModel.Title;
        ViewModel.PropertyChanged += OnViewModelPropertyChanged;
        ConfigureWindow();

        AppWindow.Closing += OnClosing;
        Closed += OnClosed;
    }

    public MainViewModel ViewModel { get; }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.Title))
        {
            Title = ViewModel.Title;
        }
    }

    private void EntriesList_DoubleTapped(object sender, DoubleTappedRoutedEventArgs e)
    {
        if (ViewModel.EditCommand.CanExecute(null))
        {
            ViewModel.EditCommand.Execute(null);
        }
    }

    // A right click selects the entry under the pointer, so the context menu acts on what the user points at.
    private void EntriesList_RightTapped(object sender, RightTappedRoutedEventArgs e)
    {
        if ((e.OriginalSource as FrameworkElement)?.DataContext is VaultEntry entry)
        {
            ViewModel.SelectedEntry = entry;
        }
    }

    private void CopyPasswordAccelerator_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args) =>
        RunAccelerator(ViewModel.CopyPasswordCommand, args);

    private void CopyUsernameAccelerator_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args) =>
        RunAccelerator(ViewModel.CopyUsernameCommand, args);

    private void CopyUrlAccelerator_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args) =>
        RunAccelerator(ViewModel.CopyUrlCommand, args);

    private static void RunAccelerator(System.Windows.Input.ICommand command, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        if (command.CanExecute(null))
        {
            command.Execute(null);
        }
    }

    // Closing cannot await, so it is cancelled first and the window is closed again once the user has decided.
    private void OnClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (_allowClose)
        {
            return;
        }

        // Always cancelled first: the clipboard cleanup below is asynchronous and must finish before the window goes.
        args.Cancel = true;

        // A second click on X while the question is open must not start another one.
        if (_isConfirmingClose)
        {
            return;
        }

        _isConfirmingClose = true;
        _ = ConfirmCloseAsync();
    }

    private async Task ConfirmCloseAsync()
    {
        try
        {
            if (ViewModel.IsDirty)
            {
                DialogChoice choice = await new WindowDialogs(this).ConfirmWithCancelAsync(
                    "Закрыть хранилище",
                    "Сохранить изменения перед закрытием?",
                    "Да",
                    "Нет",
                    "Отмена");

                if (choice == DialogChoice.Cancel)
                {
                    return;
                }

                if (choice == DialogChoice.Yes)
                {
                    await ViewModel.SaveCommand.ExecuteAsync(null);
                    if (ViewModel.IsDirty)
                    {
                        // The save failed (the error is shown in the window); do not lose the changes.
                        return;
                    }
                }
            }

            // CR-012: a secret we copied must not outlive the window (a foreign clipboard content is left alone).
            try
            {
                await _clipboard.ClearOwnSecretAsync();
            }
            catch (Exception)
            {
                // The clipboard is busy; closing must still work.
            }

            _allowClose = true;
            Close();
        }
        finally
        {
            _isConfirmingClose = false;
        }
    }

    // The session is disposed here, after the window is gone, so it cannot be disposed before saving.
    private void OnClosed(object sender, WindowEventArgs args)
    {
        _clipboard.Dispose();
        _session.Dispose();
    }

    // Resizable window of about 900x600 DIP, centered on the display.
    private void ConfigureWindow()
    {
        IntPtr hwnd = WindowNative.GetWindowHandle(this);
        double scale = GetDpiForWindow(hwnd) / 96.0;
        var size = new SizeInt32((int)(WindowWidthDip * scale), (int)(WindowHeightDip * scale));
        AppWindow.Resize(size);

        RectInt32 work = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Nearest).WorkArea;
        AppWindow.Move(new PointInt32(
            work.X + ((work.Width - size.Width) / 2),
            work.Y + ((work.Height - size.Height) / 2)));
    }

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);
}
