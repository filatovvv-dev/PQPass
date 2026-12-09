using PQPass.App.Settings;
using PQPass.App.ViewModels;
using PQPass.Core.Vault;
using Xunit;

namespace PQPass.App.Tests;

// One real vault is shared by the tests: creating and opening it runs Argon2id, which takes seconds.
public sealed class VaultFixture : IDisposable
{
    // A fixed test password, not a real secret.
    public const string Password = "correct horse battery staple";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "pqpass-app-tests-" + Guid.NewGuid().ToString("N"));

    public VaultFixture()
    {
        Directory.CreateDirectory(_directory);
        VaultPath = Path.Combine(_directory, "test1.kvault");
        VaultService.Create(VaultPath, Password);
        VaultService.Save(
            VaultPath,
            [
                new VaultEntry { Id = "1", Title = "Mail", Username = "alice", Password = "s3cret-A", Url = "https://mail.example" },
                new VaultEntry { Id = "2", Title = "Empty", Username = "", Password = "", Url = "" },
            ],
            Password);
        Session = VaultSession.Open(VaultPath, Password);
    }

    public string VaultPath { get; }

    /// <summary>Copies the vault, so a test that locks or disposes its session does not touch the shared one.</summary>
    public string CopyVault()
    {
        string copy = Path.Combine(_directory, Guid.NewGuid().ToString("N") + ".kvault");
        File.Copy(VaultPath, copy);
        return copy;
    }

    public VaultSession Session { get; }

    public void Dispose()
    {
        Session.Dispose();
        Directory.Delete(_directory, recursive: true);
    }
}

public sealed class MainViewModelCopyTests : IClassFixture<VaultFixture>
{
    private readonly VaultFixture _vault;

    public MainViewModelCopyTests(VaultFixture vault)
    {
        _vault = vault;
    }

    [Fact]
    public async Task CopyPassword_CallsSetSecretWithPasswordAndThirtySeconds()
    {
        var clipboard = new FakeClipboardService();
        MainViewModel vm = CreateViewModel(clipboard);
        vm.SelectedEntry = vm.Entries[0];

        await vm.CopyPasswordCommand.ExecuteAsync(null);

        (string secret, TimeSpan ttl) = Assert.Single(clipboard.SetCalls);
        Assert.Equal("s3cret-A", secret);
        Assert.Equal(TimeSpan.FromSeconds(30), ttl);
        Assert.Contains("Пароль скопирован", vm.NotificationMessage);
        Assert.Contains("30", vm.NotificationMessage);
        Assert.Null(vm.ErrorMessage);
    }

    [Fact]
    public void CopyCommands_CannotExecute_WithoutSelection()
    {
        MainViewModel vm = CreateViewModel(new FakeClipboardService());

        Assert.Null(vm.SelectedEntry);
        Assert.False(vm.CopyPasswordCommand.CanExecute(null));
        Assert.False(vm.CopyUsernameCommand.CanExecute(null));
        Assert.False(vm.CopyUrlCommand.CanExecute(null));
    }

    [Fact]
    public void CopyCommands_BecomeExecutable_WhenAnEntryIsSelected_AndRaiseCanExecuteChanged()
    {
        MainViewModel vm = CreateViewModel(new FakeClipboardService());
        int raised = 0;
        vm.CopyPasswordCommand.CanExecuteChanged += (_, _) => raised++;

        vm.SelectedEntry = vm.Entries[0];

        Assert.True(vm.CopyPasswordCommand.CanExecute(null));
        Assert.True(raised > 0);

        vm.SelectedEntry = null;

        Assert.False(vm.CopyPasswordCommand.CanExecute(null));
    }

    [Fact]
    public async Task CopyUsername_And_CopyUrl_CopyTheirOwnFields()
    {
        var clipboard = new FakeClipboardService();
        MainViewModel vm = CreateViewModel(clipboard);
        vm.SelectedEntry = vm.Entries[0];

        await vm.CopyUsernameCommand.ExecuteAsync(null);
        await vm.CopyUrlCommand.ExecuteAsync(null);

        Assert.Equal(["alice", "https://mail.example"], clipboard.SetCalls.Select(c => c.Secret));
    }

    [Fact]
    public async Task CopyPassword_OfEmptyField_DoesNotTouchTheClipboard()
    {
        var clipboard = new FakeClipboardService();
        MainViewModel vm = CreateViewModel(clipboard);
        vm.SelectedEntry = vm.Entries[1];

        await vm.CopyPasswordCommand.ExecuteAsync(null);

        Assert.Empty(clipboard.SetCalls);
        Assert.Contains("пусто", vm.NotificationMessage);
    }

    [Fact]
    public async Task CopyPassword_WhenClipboardFails_ShowsErrorWithoutTheSecret()
    {
        var clipboard = new FakeClipboardService { ThrowOnSet = new InvalidOperationException("clipboard is busy") };
        MainViewModel vm = CreateViewModel(clipboard);
        vm.SelectedEntry = vm.Entries[0];

        await vm.CopyPasswordCommand.ExecuteAsync(null);

        Assert.NotNull(vm.ErrorMessage);
        Assert.Contains("clipboard is busy", vm.ErrorMessage);
        Assert.DoesNotContain("s3cret-A", vm.ErrorMessage);
        Assert.Null(vm.NotificationMessage);
    }

    [Theory]
    [InlineData(60)]
    [InlineData(120)]
    public async Task CopyPassword_UsesTheBufferTimeoutFromSettings(int seconds)
    {
        var clipboard = new FakeClipboardService();
        var settings = new FakeSettingsService();
        settings.Current.BufferTimeoutSeconds = seconds;
        MainViewModel vm = CreateViewModel(clipboard, settings: settings);
        vm.SelectedEntry = vm.Entries[0];

        await vm.CopyPasswordCommand.ExecuteAsync(null);

        Assert.Equal(TimeSpan.FromSeconds(seconds), Assert.Single(clipboard.SetCalls).Ttl);
        Assert.Contains($"{seconds} секунд", vm.NotificationMessage);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public async Task CopyPassword_WithBufferTimeoutNever_AsksForNoTimer(int seconds)
    {
        var clipboard = new FakeClipboardService();
        var settings = new FakeSettingsService();
        settings.Current.BufferTimeoutSeconds = seconds;
        MainViewModel vm = CreateViewModel(clipboard, settings: settings);
        vm.SelectedEntry = vm.Entries[0];

        await vm.CopyPasswordCommand.ExecuteAsync(null);

        Assert.Equal(Timeout.InfiniteTimeSpan, Assert.Single(clipboard.SetCalls).Ttl);
        Assert.Contains("Автоочистка отключена", vm.NotificationMessage);
    }

    [Fact]
    public void AutoLockTimeout_FollowsSettings()
    {
        var settings = new FakeSettingsService();
        MainViewModel vm = CreateViewModel(new FakeClipboardService(), settings: settings);

        Assert.Equal(TimeSpan.FromMinutes(5), vm.AutoLockTimeout);

        settings.Current.AutoLockTimeoutMinutes = 0;
        Assert.Null(vm.AutoLockTimeout);
    }

    [Fact]
    public async Task OpenSettings_SavesTheNewSettings_AndRaisesSettingsChanged()
    {
        var settings = new FakeSettingsService();
        var dialogs = new FakeDialogService { SettingsResult = new AppSettings { BufferTimeoutSeconds = 120, AutoLockTimeoutMinutes = 1 } };
        MainViewModel vm = CreateViewModel(new FakeClipboardService(), settings: settings, dialogs: dialogs);
        int raised = 0;
        vm.SettingsChanged += (_, _) => raised++;

        await vm.OpenSettingsCommand.ExecuteAsync(null);

        Assert.Equal(1, raised);
        Assert.Equal(120, settings.Current.BufferTimeoutSeconds);
        Assert.Equal(TimeSpan.FromMinutes(1), vm.AutoLockTimeout);
    }

    [Fact]
    public async Task OpenSettings_WhenCancelled_ChangesNothing()
    {
        var settings = new FakeSettingsService();
        MainViewModel vm = CreateViewModel(new FakeClipboardService(), settings: settings, dialogs: new FakeDialogService());
        int raised = 0;
        vm.SettingsChanged += (_, _) => raised++;

        await vm.OpenSettingsCommand.ExecuteAsync(null);

        Assert.Equal(0, raised);
        Assert.Empty(settings.Saved);
    }

    [Fact]
    public async Task OpenSettings_WhenSaveFails_ShowsError()
    {
        var settings = new FakeSettingsService { ThrowOnSave = new IOException("disk is read-only") };
        var dialogs = new FakeDialogService { SettingsResult = new AppSettings() };
        MainViewModel vm = CreateViewModel(new FakeClipboardService(), settings: settings, dialogs: dialogs);

        await vm.OpenSettingsCommand.ExecuteAsync(null);

        Assert.Contains("disk is read-only", vm.ErrorMessage);
    }

    // Auto-lock (FR-006). These tests use their own session, because locking disposes it.

    [Fact]
    public async Task Lock_DropsEntries_AndDisposesTheSession()
    {
        string path = _vault.CopyVault();
        VaultSession session = VaultSession.Open(path, VaultFixture.Password);
        using var vm = new MainViewModel(session, new FakeDialogService(), new FakeClipboardService(), new FakeSettingsService(), path);

        bool locked = await vm.LockAsync();

        Assert.True(locked);
        Assert.True(vm.IsLocked);
        Assert.Empty(vm.Entries);
        Assert.Empty(vm.FilteredEntries);
        Assert.Throws<ObjectDisposedException>(() => session.Entries);
    }

    [Fact]
    public async Task Unlock_WithWrongPassword_StaysLockedWithError()
    {
        string path = _vault.CopyVault();
        using var vm = new MainViewModel(
            VaultSession.Open(path, VaultFixture.Password), new FakeDialogService(), new FakeClipboardService(), new FakeSettingsService(), path);
        await vm.LockAsync();
        vm.UnlockPassword = "not the password";

        await vm.UnlockCommand.ExecuteAsync(null);

        Assert.True(vm.IsLocked);
        Assert.NotNull(vm.UnlockError);
        Assert.DoesNotContain("not the password", vm.UnlockError);
        Assert.Empty(vm.Entries);
        Assert.Equal("", vm.UnlockPassword);
    }

    [Fact]
    public async Task Unlock_WithEmptyPassword_ShowsError()
    {
        string path = _vault.CopyVault();
        using var vm = new MainViewModel(
            VaultSession.Open(path, VaultFixture.Password), new FakeDialogService(), new FakeClipboardService(), new FakeSettingsService(), path);
        await vm.LockAsync();

        await vm.UnlockCommand.ExecuteAsync(null);

        Assert.True(vm.IsLocked);
        Assert.Equal("Введите мастер-пароль", vm.UnlockError);
    }

    [Fact]
    public async Task Unlock_WithCorrectPassword_RestoresEntries()
    {
        string path = _vault.CopyVault();
        using var vm = new MainViewModel(
            VaultSession.Open(path, VaultFixture.Password), new FakeDialogService(), new FakeClipboardService(), new FakeSettingsService(), path);
        await vm.LockAsync();
        vm.UnlockPassword = VaultFixture.Password;

        await vm.UnlockCommand.ExecuteAsync(null);

        Assert.False(vm.IsLocked);
        Assert.Null(vm.UnlockError);
        Assert.Equal(["Mail", "Empty"], vm.Entries.Select(e => e.Title));
        Assert.Equal("", vm.UnlockPassword);
    }

    [Fact]
    public async Task Lock_WithUnsavedChanges_SavesFirst_AndKeepsThemAfterUnlock()
    {
        string path = _vault.CopyVault();
        var dialogs = new FakeDialogService { EditResult = new VaultEntry { Id = "3", Title = "Added before lock" } };
        using var vm = new MainViewModel(
            VaultSession.Open(path, VaultFixture.Password), dialogs, new FakeClipboardService(), new FakeSettingsService(), path);
        await vm.AddCommand.ExecuteAsync(null);
        Assert.True(vm.IsDirty);

        bool locked = await vm.LockAsync();

        Assert.True(locked);
        Assert.False(vm.IsDirty);
        vm.UnlockPassword = VaultFixture.Password;
        await vm.UnlockCommand.ExecuteAsync(null);
        Assert.Contains("Added before lock", vm.Entries.Select(e => e.Title));
        Assert.Contains("автоматически", vm.NotificationMessage);
    }

    [Fact]
    public async Task Lock_WhenTheAutoSaveFails_StaysUnlocked_AndKeepsTheChanges()
    {
        string path = _vault.CopyVault();
        var dialogs = new FakeDialogService { EditResult = new VaultEntry { Id = "3", Title = "Must not be lost" } };
        VaultSession session = VaultSession.Open(path, VaultFixture.Password);
        using var vm = new MainViewModel(session, dialogs, new FakeClipboardService(), new FakeSettingsService(), path);
        await vm.AddCommand.ExecuteAsync(null);

        // Removing the directory makes the save fail with an IOException.
        string directory = Path.GetDirectoryName(path)!;
        string moved = directory + ".moved";
        Directory.Move(directory, moved);
        try
        {
            bool locked = await vm.LockAsync();

            Assert.False(locked);
            Assert.False(vm.IsLocked);
            Assert.True(vm.IsDirty);
            Assert.Contains("Must not be lost", vm.Entries.Select(e => e.Title));
            Assert.NotNull(vm.ErrorMessage);
        }
        finally
        {
            Directory.Move(moved, directory);
        }
    }

    private MainViewModel CreateViewModel(
        FakeClipboardService clipboard,
        FakeSettingsService? settings = null,
        FakeDialogService? dialogs = null) =>
        new(_vault.Session, dialogs ?? new FakeDialogService(), clipboard, settings ?? new FakeSettingsService(), _vault.VaultPath);
}
