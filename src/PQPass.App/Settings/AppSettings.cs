namespace PQPass.App.Settings;

/// <summary>
/// Public application settings stored in %APPDATA%\PQPass\settings.json. They are not secrets and are not
/// kept in the .kvault file.
/// </summary>
public sealed class AppSettings
{
    /// <summary>
    /// Seconds until a copied value is removed from the clipboard (FR-005). Zero or a negative value means "never".
    /// </summary>
    public int BufferTimeoutSeconds { get; set; } = 30;

    /// <summary>
    /// Minutes of inactivity until the vault is locked (FR-006). Zero or a negative value means "never".
    /// </summary>
    public int AutoLockTimeoutMinutes { get; set; } = 5;

    /// <summary>The version of the settings file layout.</summary>
    public int SchemaVersion { get; set; } = 1;

    /// <summary>Creates an independent copy, so a dialog can edit values without touching the live settings.</summary>
    public AppSettings Clone() => new()
    {
        BufferTimeoutSeconds = BufferTimeoutSeconds,
        AutoLockTimeoutMinutes = AutoLockTimeoutMinutes,
        SchemaVersion = SchemaVersion,
    };
}
