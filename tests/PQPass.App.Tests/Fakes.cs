using PQPass.App.Services;
using PQPass.App.Settings;
using PQPass.Core.Vault;

namespace PQPass.App.Tests;

internal sealed class FakeClipboardService : IClipboardService
{
    public List<(string Secret, TimeSpan Ttl)> SetCalls { get; } = [];

    // When set, SetSecretAsync throws it (the clipboard can be locked by another process).
    public Exception? ThrowOnSet { get; set; }

    public Task SetSecretAsync(string secret, TimeSpan ttl)
    {
        if (ThrowOnSet is not null)
        {
            throw ThrowOnSet;
        }

        SetCalls.Add((secret, ttl));
        return Task.CompletedTask;
    }

    public Task ClearIfMatchesAsync(string secret) => Task.CompletedTask;

    public Task ClearNowAsync() => Task.CompletedTask;
}

internal sealed class FakeDialogService : IDialogService
{
    public Task<string?> PickVaultToOpenAsync() => Task.FromResult<string?>(null);

    public Task<string?> PickVaultToCreateAsync() => Task.FromResult<string?>(null);

    public Task ShowMessageAsync(string title, string message) => Task.CompletedTask;

    public Task<bool> ConfirmAsync(string title, string message, string yesText, string noText) => Task.FromResult(false);

    public Task<DialogChoice> ConfirmWithCancelAsync(string title, string message, string yesText, string noText, string cancelText) =>
        Task.FromResult(DialogChoice.Cancel);

    // What EditEntryAsync returns: null means "cancelled".
    public VaultEntry? EditResult { get; set; }

    // What ShowSettingsAsync returns: null means "cancelled".
    public AppSettings? SettingsResult { get; set; }

    public Task<VaultEntry?> EditEntryAsync(VaultEntry? existing) => Task.FromResult(EditResult);

    public Task<AppSettings?> ShowSettingsAsync(AppSettings current) => Task.FromResult(SettingsResult);
}
