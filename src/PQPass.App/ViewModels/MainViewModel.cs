using System.Collections.ObjectModel;
using System.Security.Cryptography;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PQPass.App.Services;
using PQPass.App.Settings;
using PQPass.Core.Vault;

namespace PQPass.App.ViewModels;

/// <summary>
/// State and commands of the main window. The entries live here while the vault is unlocked;
/// <see cref="VaultSession.Save"/> writes them to the file. The view model owns the session: it disposes it
/// when the vault is locked (FR-006) and in <see cref="Dispose"/>, and opens a new one on unlock.
/// </summary>
public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    private readonly IDialogService _dialogs;
    private readonly IClipboardService _clipboard;
    private readonly ISettingsService _settings;
    private readonly string _vaultPath;
    private readonly string _fileName;

    // Null while the vault is locked.
    private VaultSession? _session;

    // True when the last lock saved unsaved changes by itself; the user is told after unlocking.
    private bool _autoSavedOnLock;

    // Incremented on every notification, so an old auto-close timer cannot hide a newer message.
    private long _notificationId;

    // Incremented on every change, so a change made while a save is running keeps the vault dirty.
    private long _version;

    private static readonly TimeSpan NotificationDuration = TimeSpan.FromSeconds(3);

    /// <param name="session">The unlocked session. The view model takes ownership.</param>
    /// <param name="vaultPath">The vault file; it is needed to open the vault again after an auto-lock.</param>
    public MainViewModel(
        VaultSession session,
        IDialogService dialogs,
        IClipboardService clipboard,
        ISettingsService settings,
        string vaultPath)
    {
        _session = session;
        _dialogs = dialogs;
        _clipboard = clipboard;
        _settings = settings;
        _vaultPath = vaultPath;
        _fileName = Path.GetFileName(vaultPath);
        Entries = new ObservableCollection<VaultEntry>(session.Entries);
        FilteredEntries = [];
        SearchText = "";
        UnlockPassword = "";
        ApplyFilter();
    }

    /// <summary>All entries of the vault.</summary>
    public ObservableCollection<VaultEntry> Entries { get; }

    /// <summary>The entries that match <see cref="SearchText"/>.</summary>
    public ObservableCollection<VaultEntry> FilteredEntries { get; }

    [ObservableProperty]
    public partial string SearchText { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(
        nameof(EditCommand),
        nameof(DeleteCommand),
        nameof(CopyPasswordCommand),
        nameof(CopyUsernameCommand),
        nameof(CopyUrlCommand))]
    public partial VaultEntry? SelectedEntry { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Title))]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand))]
    public partial bool IsDirty { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand))]
    public partial bool IsSaving { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasError))]
    public partial string? ErrorMessage { get; set; }

    public bool HasError => ErrorMessage is not null;

    /// <summary>True while the vault is locked: the session is closed and the entries are gone from memory.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUnlocked))]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand))]
    public partial bool IsLocked { get; set; }

    public bool IsUnlocked => !IsLocked;

    /// <summary>The master password typed on the lock screen. It is cleared after every attempt.</summary>
    [ObservableProperty]
    public partial string UnlockPassword { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUnlockError))]
    public partial string? UnlockError { get; set; }

    public bool HasUnlockError => UnlockError is not null;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial bool IsUnlocking { get; set; }

    /// <summary>Raised after the settings were changed in the dialog, so the window can restart its timers.</summary>
    public event EventHandler? SettingsChanged;

    /// <summary>How long a copied value stays on the clipboard; <see cref="Timeout.InfiniteTimeSpan"/> means never.</summary>
    public TimeSpan ClipboardTimeout => _settings.Current.BufferTimeoutSeconds > 0
        ? TimeSpan.FromSeconds(_settings.Current.BufferTimeoutSeconds)
        : Timeout.InfiniteTimeSpan;

    /// <summary>The idle time until the vault is locked, or null if auto-lock is off.</summary>
    public TimeSpan? AutoLockTimeout => _settings.Current.AutoLockTimeoutMinutes > 0
        ? TimeSpan.FromMinutes(_settings.Current.AutoLockTimeoutMinutes)
        : null;

    /// <summary>A short success message (for example, "copied"); it hides itself after a few seconds.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNotification))]
    public partial string? NotificationMessage { get; set; }

    public bool HasNotification => NotificationMessage is not null;

    /// <summary>The window title: the file name, and a star while there are unsaved changes.</summary>
    public string Title => IsDirty ? $"PQPass — {_fileName} *" : $"PQPass — {_fileName}";

    public int TotalCount => Entries.Count;

    public int FilteredCount => FilteredEntries.Count;

    public string StatusText => SearchText.Length == 0
        ? $"Записей: {TotalCount}"
        : $"Найдено: {FilteredCount} из {TotalCount}";

    partial void OnSearchTextChanged(string value) => ApplyFilter();

    [RelayCommand]
    private async Task Add()
    {
        VaultEntry? entry = await _dialogs.EditEntryAsync(null);
        if (entry is null)
        {
            return;
        }

        Entries.Add(entry);
        MarkChanged(entry);
    }

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private async Task Edit()
    {
        VaultEntry? selected = SelectedEntry;
        if (selected is null)
        {
            return;
        }

        VaultEntry? updated = await _dialogs.EditEntryAsync(selected);
        if (updated is null)
        {
            return;
        }

        int index = IndexOfId(selected.Id);
        if (index < 0)
        {
            return;
        }

        Entries[index] = updated;
        MarkChanged(updated);
    }

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private async Task Delete()
    {
        VaultEntry? selected = SelectedEntry;
        if (selected is null)
        {
            return;
        }

        if (!await _dialogs.ConfirmAsync("Удалить запись?", selected.Title, "Удалить", "Отмена"))
        {
            return;
        }

        int index = IndexOfId(selected.Id);
        if (index < 0)
        {
            return;
        }

        Entries.RemoveAt(index);
        MarkChanged(null);
    }

    [RelayCommand(CanExecute = nameof(CanSave))]
    private async Task Save()
    {
        VaultSession? session = _session;
        if (session is null)
        {
            return;
        }

        IsSaving = true;
        ErrorMessage = null;
        long savedVersion = _version;
        try
        {
            // A snapshot: the user can still edit the collection while the file is being written.
            List<VaultEntry> snapshot = [.. Entries];
            await Task.Run(() => session.Save(snapshot));
            IsDirty = _version != savedVersion;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            ErrorMessage = $"Не удалось сохранить: {ex.Message}";
        }
        finally
        {
            IsSaving = false;
        }
    }

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private Task CopyPassword() => CopyAsync(SelectedEntry?.Password, "Пароль");

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private Task CopyUsername() => CopyAsync(SelectedEntry?.Username, "Логин");

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private Task CopyUrl() => CopyAsync(SelectedEntry?.Url, "URL");

    [RelayCommand]
    private async Task OpenSettings()
    {
        AppSettings? updated = await _dialogs.ShowSettingsAsync(_settings.Current.Clone());
        if (updated is null)
        {
            return;
        }

        try
        {
            _settings.Save(updated);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = $"Не удалось сохранить настройки: {ex.Message}";
            return;
        }

        SettingsChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>
    /// Locks the vault (FR-006): unsaved changes are saved first, without a dialog, then the session is disposed
    /// (its keys are zeroed) and the entries are dropped. If the save fails the vault stays unlocked, because
    /// locking would lose the changes.
    /// </summary>
    /// <returns>True if the vault is locked now.</returns>
    public async Task<bool> LockAsync()
    {
        if (IsLocked)
        {
            return true;
        }

        while (IsSaving)
        {
            await Task.Delay(50);
        }

        bool saved = false;
        if (IsDirty)
        {
            await SaveCommand.ExecuteAsync(null);
            if (IsDirty)
            {
                return false;
            }

            saved = true;
        }

        _autoSavedOnLock = saved;
        SelectedEntry = null;
        SearchText = "";
        Entries.Clear();
        ApplyFilter();
        _session?.Dispose();
        _session = null;
        NotificationMessage = null;
        ErrorMessage = null;
        UnlockError = null;
        UnlockPassword = "";
        IsLocked = true;
        return true;
    }

    [RelayCommand(CanExecute = nameof(CanUnlock))]
    private async Task Unlock()
    {
        string password = UnlockPassword;
        if (password.Length == 0)
        {
            UnlockError = "Введите мастер-пароль";
            return;
        }

        IsUnlocking = true;
        UnlockError = null;
        try
        {
            // Argon2id takes a second or two, so it runs off the UI thread.
            VaultSession session = await Task.Run(() => VaultSession.Open(_vaultPath, password));

            _session = session;
            foreach (VaultEntry entry in session.Entries)
            {
                Entries.Add(entry);
            }

            _version++;
            IsDirty = false;
            ApplyFilter();
            IsLocked = false;

            if (_autoSavedOnLock)
            {
                _autoSavedOnLock = false;
                Notify("Изменения были сохранены автоматически при блокировке");
            }
        }
        catch (CryptographicException)
        {
            UnlockError = "Неверный мастер-пароль или файл повреждён";
        }
        catch (VaultFormatException ex)
        {
            UnlockError = $"Файл не является хранилищем PQPass или использует неподдерживаемый формат: {ex.Message}";
        }
        catch (FileNotFoundException)
        {
            UnlockError = $"Файл не найден: {_vaultPath}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            UnlockError = $"Не удалось прочитать файл: {ex.Message}";
        }
        finally
        {
            IsUnlocking = false;
            UnlockPassword = "";
        }
    }

    private bool CanUnlock() => !IsUnlocking;

    /// <summary>Disposes the session, zeroing its keys. The window calls this when it is closed.</summary>
    public void Dispose()
    {
        _session?.Dispose();
        _session = null;
    }

    // The value is never logged or shown; only the field name appears in messages.
    private async Task CopyAsync(string? value, string fieldName)
    {
        if (string.IsNullOrEmpty(value))
        {
            Notify($"{fieldName}: поле пустое, копировать нечего");
            return;
        }

        TimeSpan timeout = ClipboardTimeout;
        try
        {
            await _clipboard.SetSecretAsync(value, timeout);
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Не удалось скопировать: {ex.Message}";
            return;
        }

        ErrorMessage = null;
        Notify(timeout == Timeout.InfiniteTimeSpan
            ? $"{fieldName} скопирован. Автоочистка отключена: буфер очистится при закрытии окна"
            : $"{fieldName} скопирован. Будет очищен через {(int)timeout.TotalSeconds} секунд");
    }

    private void Notify(string message)
    {
        long id = ++_notificationId;
        NotificationMessage = message;
        _ = HideNotificationLaterAsync(id);
    }

    private async Task HideNotificationLaterAsync(long id)
    {
        await Task.Delay(NotificationDuration);
        if (id == _notificationId)
        {
            NotificationMessage = null;
        }
    }

    private bool HasSelection() => SelectedEntry is not null;

    private bool CanSave() => IsDirty && !IsSaving && !IsLocked;

    private int IndexOfId(string id)
    {
        for (int i = 0; i < Entries.Count; i++)
        {
            if (Entries[i].Id == id)
            {
                return i;
            }
        }

        return -1;
    }

    // Any Add/Edit/Delete: the vault differs from the file now.
    private void MarkChanged(VaultEntry? toSelect)
    {
        _version++;
        IsDirty = true;
        ApplyFilter();
        SelectedEntry = toSelect is not null && FilteredEntries.Contains(toSelect) ? toSelect : null;
    }

    private void ApplyFilter()
    {
        VaultEntry? selected = SelectedEntry;
        string query = SearchText.Trim();

        FilteredEntries.Clear();
        foreach (VaultEntry entry in Entries)
        {
            if (query.Length == 0 || Matches(entry, query))
            {
                FilteredEntries.Add(entry);
            }
        }

        // Clear() resets the list selection; restore it when the entry is still visible.
        SelectedEntry = selected is not null && FilteredEntries.Contains(selected) ? selected : null;

        OnPropertyChanged(nameof(TotalCount));
        OnPropertyChanged(nameof(FilteredCount));
        OnPropertyChanged(nameof(StatusText));
    }

    private static bool Matches(VaultEntry entry, string query) =>
        Contains(entry.Title, query)
        || Contains(entry.Username, query)
        || Contains(entry.Url, query)
        || Contains(entry.Notes, query);

    private static bool Contains(string? text, string query) =>
        text is not null && text.Contains(query, StringComparison.OrdinalIgnoreCase);
}
