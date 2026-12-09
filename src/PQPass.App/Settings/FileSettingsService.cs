using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace PQPass.App.Settings;

/// <summary>Keeps the settings in a JSON file, by default %APPDATA%\PQPass\settings.json.</summary>
public sealed class FileSettingsService : ISettingsService
{
    // Web defaults give camelCase names.
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    private readonly string _path;

    /// <param name="path">The settings file; the default location is used when null.</param>
    public FileSettingsService(string? path = null)
    {
        _path = path ?? DefaultPath;
    }

    public static string DefaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "PQPass",
        "settings.json");

    public AppSettings Current { get; private set; } = new();

    public void Load()
    {
        try
        {
            if (!File.Exists(_path))
            {
                Current = new AppSettings();
                return;
            }

            using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read);
            Current = JsonSerializer.Deserialize<AppSettings>(stream, JsonOptions) ?? new AppSettings();
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            // A damaged settings file must not stop the app: fall back to the defaults.
            Debug.WriteLine($"Settings file could not be read, defaults are used: {ex.GetType().Name}");
            Current = new AppSettings();
        }
    }

    public void Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        string? directory = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        // A temporary file next to the target, then a move, so a crash cannot leave half a file.
        string tempPath = $"{_path}.{Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}.tmp";
        try
        {
            File.WriteAllBytes(tempPath, JsonSerializer.SerializeToUtf8Bytes(settings, JsonOptions));
            File.Move(tempPath, _path, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }

        Current = settings.Clone();
    }
}
