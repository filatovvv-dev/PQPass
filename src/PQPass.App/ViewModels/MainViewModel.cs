using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PQPass.App.Services;
using PQPass.Core.Vault;

namespace PQPass.App.ViewModels;

/// <summary>
/// State and commands of the main window. The entries live here while the window is open;
/// <see cref="VaultSession.Save"/> writes them to the file. The view model does not own the session.
/// </summary>
public sealed partial class MainViewModel : ObservableObject
{
    private readonly VaultSession _session;
    private readonly IDialogService _dialogs;
    private readonly IClipboardService _clipboard;
    private readonly string _fileName;

    // Incremented on every notification, so an old auto-close timer cannot hide a newer message.
    private long _notificationId;

    // Incremented on every change, so a change made while a save is running keeps the vault dirty.
    private long _version;

    /// <summary>How long a copied value stays on the clipboard (FR-005 default).</summary>
    public static readonly TimeSpan ClipboardTimeout = TimeSpan.FromSeconds(30);

    private static readonly TimeSpan NotificationDuration = TimeSpan.FromSeconds(3);

    public MainViewModel(VaultSession session, IDialogService dialogs, IClipboardService clipboard, string vaultPath)
    {
        _session = session;
        _dialogs = dialogs;
        _clipboard = clipboard;
        _fileName = Path.GetFileName(vaultPath);
        Entries = new ObservableCollection<VaultEntry>(session.Entries);
        FilteredEntries = [];
        SearchText = "";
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
        IsSaving = true;
        ErrorMessage = null;
        long savedVersion = _version;
        try
        {
            // A snapshot: the user can still edit the collection while the file is being written.
            List<VaultEntry> snapshot = [.. Entries];
            await Task.Run(() => _session.Save(snapshot));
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

    // The value is never logged or shown; only the field name appears in messages.
    private async Task CopyAsync(string? value, string fieldName)
    {
        if (string.IsNullOrEmpty(value))
        {
            Notify($"{fieldName}: поле пустое, копировать нечего");
            return;
        }

        try
        {
            await _clipboard.SetSecretAsync(value, ClipboardTimeout);
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Не удалось скопировать: {ex.Message}";
            return;
        }

        ErrorMessage = null;
        Notify($"{fieldName} скопирован. Будет очищен через {(int)ClipboardTimeout.TotalSeconds} секунд");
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

    private bool CanSave() => IsDirty && !IsSaving;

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
