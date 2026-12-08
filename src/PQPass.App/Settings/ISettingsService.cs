namespace PQPass.App.Settings;

/// <summary>Loads and saves <see cref="AppSettings"/>.</summary>
public interface ISettingsService
{
    /// <summary>The current settings. Defaults until <see cref="Load"/> finds a valid file.</summary>
    AppSettings Current { get; }

    /// <summary>Reads the settings. A missing or damaged file gives the defaults and does not throw.</summary>
    void Load();

    /// <summary>Stores the settings and makes them current.</summary>
    /// <exception cref="IOException">The file cannot be written.</exception>
    void Save(AppSettings settings);
}
