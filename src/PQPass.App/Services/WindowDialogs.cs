using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace PQPass.App.Services;

/// <summary>WinUI 3 implementation of <see cref="IUnlockDialogs"/>. Pickers need the window handle in unpackaged apps.</summary>
public sealed class WindowDialogs : IUnlockDialogs
{
    private readonly Window _window;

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
        picker.FileTypeChoices.Add("Хранилище PQPass", [".kvault"]);

        var file = await picker.PickSaveFileAsync();
        return file?.Path;
    }

    public async Task ShowMessageAsync(string title, string message)
    {
        var dialog = new ContentDialog
        {
            Title = title,
            Content = message,
            CloseButtonText = "OK",
            XamlRoot = _window.Content.XamlRoot,
        };

        await dialog.ShowAsync();
    }
}
