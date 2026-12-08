using PQPass.App.Settings;
using PQPass.Core.Vault;

namespace PQPass.App.Services;

/// <summary>The answer of a three-way question dialog.</summary>
public enum DialogChoice
{
    Yes,
    No,
    Cancel,
}

/// <summary>Window-bound UI shared by all windows: file pickers and dialogs.</summary>
public interface IDialogService
{
    /// <summary>Shows the open-file picker for *.kvault. Returns null if the user cancelled.</summary>
    Task<string?> PickVaultToOpenAsync();

    /// <summary>Shows the save-file picker for a new *.kvault. Returns null if the user cancelled.</summary>
    Task<string?> PickVaultToCreateAsync();

    /// <summary>Shows a message dialog with an OK button and waits until it is closed.</summary>
    Task ShowMessageAsync(string title, string message);

    /// <summary>Asks a yes/no question. Returns true only if the user chose <paramref name="yesText"/>.</summary>
    Task<bool> ConfirmAsync(string title, string message, string yesText, string noText);

    /// <summary>Asks a yes/no/cancel question (for example, save changes before closing).</summary>
    Task<DialogChoice> ConfirmWithCancelAsync(string title, string message, string yesText, string noText, string cancelText);

    /// <summary>Shows the entry editor. <paramref name="existing"/> is null to create a new entry; returns null if cancelled.</summary>
    Task<VaultEntry?> EditEntryAsync(VaultEntry? existing);

    /// <summary>Shows the settings dialog for a copy of <paramref name="current"/>. Returns the new settings, or null if cancelled.</summary>
    Task<AppSettings?> ShowSettingsAsync(AppSettings current);
}
