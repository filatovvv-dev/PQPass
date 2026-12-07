using System.Security.Cryptography;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PQPass.App.Services;
using PQPass.Core.Vault;

namespace PQPass.App.ViewModels;

/// <summary>State and commands of the unlock window. The master password is cleared after every attempt.</summary>
public sealed partial class UnlockViewModel : ObservableObject
{
    private readonly IDialogService _dialogs;
    private readonly Action<VaultSession, string> _onUnlocked;

    /// <param name="dialogs">Pickers and dialogs of the unlock window.</param>
    /// <param name="onUnlocked">
    /// Called with the opened session and the vault path. The callback takes ownership of the session;
    /// if it throws, the view model disposes the session.
    /// </param>
    public UnlockViewModel(IDialogService dialogs, Action<VaultSession, string> onUnlocked)
    {
        _dialogs = dialogs;
        _onUnlocked = onUnlocked;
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
    // On success the session is handed to the callback, which opens the main window.
    private async Task OpenAndReportAsync(string path, string password)
    {
        VaultSession session;
        try
        {
            session = await Task.Run(() => VaultSession.Open(path, password));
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

        try
        {
            _onUnlocked(session, path);
        }
        catch (Exception ex)
        {
            // The main window could not be created, so nobody owns the session: dispose it here.
            session.Dispose();
            ErrorMessage = $"Не удалось открыть главное окно: {ex.Message}";
        }
    }
}
