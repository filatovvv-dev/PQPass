using PQPass.App.Settings;
using Xunit;

namespace PQPass.App.Tests;

public sealed class FileSettingsServiceTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "pqpass-settings-tests-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public void Load_WithoutFile_GivesDefaults()
    {
        var service = new FileSettingsService(Path.Combine(_directory, "settings.json"));

        service.Load();

        Assert.Equal(30, service.Current.BufferTimeoutSeconds);
        Assert.Equal(5, service.Current.AutoLockTimeoutMinutes);
        Assert.Equal(1, service.Current.SchemaVersion);
    }

    [Fact]
    public void Save_CreatesDirectory_AndLoadReadsItBack()
    {
        string path = Path.Combine(_directory, "nested", "settings.json");
        new FileSettingsService(path).Save(new AppSettings { BufferTimeoutSeconds = 60, AutoLockTimeoutMinutes = 1 });

        var reloaded = new FileSettingsService(path);
        reloaded.Load();

        Assert.Equal(60, reloaded.Current.BufferTimeoutSeconds);
        Assert.Equal(1, reloaded.Current.AutoLockTimeoutMinutes);
    }

    [Fact]
    public void Save_WritesIndentedCamelCaseJson_AndLeavesNoTemporaryFile()
    {
        string path = Path.Combine(_directory, "settings.json");

        new FileSettingsService(path).Save(new AppSettings());

        string json = File.ReadAllText(path);
        Assert.Contains("\"bufferTimeoutSeconds\": 30", json);
        Assert.Contains("\"autoLockTimeoutMinutes\": 5", json);
        Assert.Contains("\n", json);
        Assert.Equal([path], Directory.GetFiles(_directory));
    }

    [Fact]
    public void Save_MakesTheSettingsCurrent_AsACopy()
    {
        var service = new FileSettingsService(Path.Combine(_directory, "settings.json"));
        var settings = new AppSettings { BufferTimeoutSeconds = 120 };

        service.Save(settings);
        settings.BufferTimeoutSeconds = 5;

        Assert.Equal(120, service.Current.BufferTimeoutSeconds);
    }

    [Theory]
    [InlineData("{ not json")]
    [InlineData("")]
    [InlineData("[1, 2, 3]")]
    public void Load_WithDamagedFile_GivesDefaultsWithoutThrowing(string content)
    {
        Directory.CreateDirectory(_directory);
        string path = Path.Combine(_directory, "settings.json");
        File.WriteAllText(path, content);
        var service = new FileSettingsService(path);

        service.Load();

        Assert.Equal(30, service.Current.BufferTimeoutSeconds);
        Assert.Equal(5, service.Current.AutoLockTimeoutMinutes);
    }
}
