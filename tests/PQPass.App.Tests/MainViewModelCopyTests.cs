using PQPass.App.ViewModels;
using PQPass.Core.Vault;
using Xunit;

namespace PQPass.App.Tests;

// One real vault is shared by the tests: creating and opening it runs Argon2id, which takes seconds.
public sealed class VaultFixture : IDisposable
{
    // A fixed test password, not a real secret.
    private const string Password = "correct horse battery staple";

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

    private MainViewModel CreateViewModel(FakeClipboardService clipboard) =>
        new(_vault.Session, new FakeDialogService(), clipboard, _vault.VaultPath);
}
