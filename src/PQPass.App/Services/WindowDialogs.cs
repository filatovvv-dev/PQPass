using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using PQPass.App.Settings;
using PQPass.App.Views;
using PQPass.Core.Vault;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace PQPass.App.Services;

/// <summary>WinUI 3 implementation of <see cref="IDialogService"/>. Pickers need the window handle in unpackaged apps.</summary>
public sealed class WindowDialogs : IDialogService
{
    private readonly Window _window;
    private ContentDialog? _current;

    /// <summary>
    /// Raised when the user does something inside an open dialog. Dialogs live in their own popup, so the
    /// window's own input handlers do not see this activity, and the idle timer must be told about it.
    /// </summary>
    public event Action? UserActivity;

    public WindowDialogs(Window window)
    {
        _window = window;
    }

    public async Task<string?> PickVaultToOpenAsync()
    {
        var picker = new FileOpenPicker();
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(_window));
        picker.FileTypeFilter.Add(".kvault");

        var file = await picker.PickSingleFileAsync();
        return file?.Path;
    }

    public async Task<string?> PickVaultToCreateAsync()
    {
        var picker = new FileSavePicker { SuggestedFileName = "vault" };
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(_window));
        picker.FileTypeChoices.Add("KVault Files", [".kvault"]);

        var file = await picker.PickSaveFileAsync();
        return file?.Path;
    }

    public async Task ShowMessageAsync(string title, string message)
    {
        await ShowDialogAsync(new ContentDialog
        {
            Title = title,
            Content = message,
            CloseButtonText = "OK",
        });
    }

    public async Task<bool> ConfirmAsync(string title, string message, string yesText, string noText)
    {
        ContentDialogResult result = await ShowDialogAsync(new ContentDialog
        {
            Title = title,
            Content = message,
            PrimaryButtonText = yesText,
            CloseButtonText = noText,
            DefaultButton = ContentDialogButton.Close,
        });

        return result == ContentDialogResult.Primary;
    }

    public async Task<DialogChoice> ConfirmWithCancelAsync(string title, string message, string yesText, string noText, string cancelText)
    {
        ContentDialogResult result = await ShowDialogAsync(new ContentDialog
        {
            Title = title,
            Content = message,
            PrimaryButtonText = yesText,
            SecondaryButtonText = noText,
            CloseButtonText = cancelText,
            DefaultButton = ContentDialogButton.Primary,
        });

        return result switch
        {
            ContentDialogResult.Primary => DialogChoice.Yes,
            ContentDialogResult.Secondary => DialogChoice.No,
            _ => DialogChoice.Cancel,
        };
    }

    public async Task<VaultEntry?> EditEntryAsync(VaultEntry? existing)
    {
        var dialog = new EditEntryDialog(existing);
        ContentDialogResult result = await ShowDialogAsync(dialog);
        return result == ContentDialogResult.Primary ? dialog.Result : null;
    }

    public async Task<AppSettings?> ShowSettingsAsync(AppSettings current)
    {
        var dialog = new SettingsDialog(current);
        ContentDialogResult result = await ShowDialogAsync(dialog);
        return result == ContentDialogResult.Primary ? dialog.Result : null;
    }

    /// <summary>Closes the open dialog, if any, as if the user had dismissed it (used when the vault is locked).</summary>
    public void CloseOpenDialog() => _current?.Hide();

    // A window can show only one ContentDialog at a time; a second request is treated as "closed without a choice".
    private async Task<ContentDialogResult> ShowDialogAsync(ContentDialog dialog)
    {
        if (_current is not null)
        {
            return ContentDialogResult.None;
        }

        _current = dialog;
        var keyHandler = new KeyEventHandler((_, _) => UserActivity?.Invoke());
        var pointerHandler = new PointerEventHandler((_, _) => UserActivity?.Invoke());
        dialog.AddHandler(UIElement.KeyDownEvent, keyHandler, handledEventsToo: true);
        dialog.AddHandler(UIElement.PointerPressedEvent, pointerHandler, handledEventsToo: true);
        dialog.AddHandler(UIElement.PointerMovedEvent, pointerHandler, handledEventsToo: true);
        try
        {
            dialog.XamlRoot = _window.Content.XamlRoot;
            return await dialog.ShowAsync();
        }
        finally
        {
            dialog.RemoveHandler(UIElement.KeyDownEvent, keyHandler);
            dialog.RemoveHandler(UIElement.PointerPressedEvent, pointerHandler);
            dialog.RemoveHandler(UIElement.PointerMovedEvent, pointerHandler);
            _current = null;
        }
    }
}
