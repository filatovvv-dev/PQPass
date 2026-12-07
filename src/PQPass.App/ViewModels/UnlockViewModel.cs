using System.Security.Cryptography;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Xaml;
using PQPass.App.Services;
using PQPass.Core.Vault;

namespace PQPass.App.ViewModels;

/// <summary>State and commands of the unlock window. The master password is cleared after every attempt.</summary>
public sealed partial class UnlockViewModel : ObservableObject
{
    private readonly IDialogService _dialogs;

    public UnlockViewModel(IDialogService dialogs)
    {
        _dialogs = dialogs;
        Password = "";
        VaultPath = "";
    }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(BrowseCommand), nameof(OpenCommand), nameof(CreateCommand))]
    public partial bool IsLoading { get; set; }

    [ObservableProperty]
    public partial string Password { get; set; }

    [ObservableProperty]
    public partial string VaultPath { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasError))]
    public partial string? ErrorMessage { get; set; }

    public bool HasError => ErrorMessage is not null;

    private bool CanRun() => !IsLoading;

    [RelayCommand(CanExecute = nameof(CanRun))]
    private async Task Browse()
    {
        string? path = await _dialogs.PickVaultToOpenAsync();
        if (path is not null)
        {
            VaultPath = path;
        }
    }

    [RelayCommand(CanExecute = nameof(CanRun))]
    private async Task Open()
    {
        if (Password.Length == 0)
        {
            ErrorMessage = "Введите мастер-пароль";
            return;
        }

        if (VaultPath.Length == 0)
        {
            ErrorMessage = "Выберите файл хранилища";
            return;
        }

        string path = VaultPath;
        string password = Password;
        IsLoading = true;
        ErrorMessage = null;
        try
        {
            await OpenAndReportAsync(path, password);
        }
        finally
        {
            IsLoading = false;
            Password = "";
        }
    }

    [RelayCommand(CanExecute = nameof(CanRun))]
    private async Task Create()
    {
        if (Password.Length == 0)
        {
            ErrorMessage = "Введите мастер-пароль";
            return;
        }

        string? path = await _dialogs.PickVaultToCreateAsync();
        if (path is null)
        {
            return;
        }

        string password = Password;
        IsLoading = true;
        ErrorMessage = null;
        try
        {
            // The save picker may leave an empty placeholder file; VaultService.Create refuses existing files.
            if (new FileInfo(path) is { Exists: true, Length: 0 })
            {
                File.Delete(path);
            }

            await Task.Run(() => VaultService.Create(path, password));
            VaultPath = path;
            await OpenAndReportAsync(path, password);
        }
        catch (IOException ex)
        {
            ErrorMessage = $"Не удалось создать файл: {ex.Message}";
        }
        catch (UnauthorizedAccessException)
        {
            ErrorMessage = $"Нет доступа к файлу: {path}";
        }
        finally
        {
            IsLoading = false;
            Password = "";
        }
    }

    // Opens the vault off the UI thread (Argon2id takes a second or two) and maps every failure to a message.
    // On success the entry count is shown, the session is disposed and the application exits (005a only).
    private async Task OpenAndReportAsync(string path, string password)
    {
        try
        {
            using VaultSession session = await Task.Run(() => VaultSession.Open(path, password));
            await _dialogs.ShowMessageAsync("PQPass", $"Хранилище открыто. Записей: {session.Entries.Count}");
        }
        catch (CryptographicException)
        {
            ErrorMessage = "Неверный мастер-пароль или файл повреждён";
            return;
        }
        catch (VaultFormatException ex)
        {
            ErrorMessage = $"Файл не является хранилищем PQPass или использует неподдерживаемый формат: {ex.Message}";
            return;
        }
        catch (FileNotFoundException)
        {
            ErrorMessage = $"Файл не найден: {path}";
            return;
        }
        catch (IOException ex)
        {
            ErrorMessage = $"Не удалось прочитать файл: {ex.Message}";
            return;
        }
        catch (UnauthorizedAccessException)
        {
            ErrorMessage = $"Нет доступа к файлу: {path}";
            return;
        }

        Application.Current.Exit();
    }
}
