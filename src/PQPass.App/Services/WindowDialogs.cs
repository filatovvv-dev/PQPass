using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using PQPass.App.Views;
using PQPass.Core.Vault;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace PQPass.App.Services;

/// <summary>WinUI 3 implementation of <see cref="IDialogService"/>. Pickers need the window handle in unpackaged apps.</summary>
public sealed class WindowDialogs : IDialogService
{
    private readonly Window _window;
    private bool _dialogOpen;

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

    // A window can show only one ContentDialog at a time; a second request is treated as "closed without a choice".
    private async Task<ContentDialogResult> ShowDialogAsync(ContentDialog dialog)
    {
        if (_dialogOpen)
        {
            return ContentDialogResult.None;
        }

        _dialogOpen = true;
        try
        {
            dialog.XamlRoot = _window.Content.XamlRoot;
            return await dialog.ShowAsync();
        }
        finally
        {
            _dialogOpen = false;
        }
    }
}
