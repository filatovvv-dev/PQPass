namespace PQPass.App.Services;

/// <summary>The window-bound UI the unlock view model needs: file pickers and a message dialog.</summary>
public interface IUnlockDialogs
{
    /// <summary>Shows the open-file picker for *.kvault. Returns null if the user cancelled.</summary>
    Task<string?> PickVaultToOpenAsync();

    /// <summary>Shows the save-file picker for a new *.kvault. Returns null if the user cancelled.</summary>
    Task<string?> PickVaultToCreateAsync();

    /// <summary>Shows a message dialog with an OK button and waits until it is closed.</summary>
    Task ShowMessageAsync(string title, string message);
}
