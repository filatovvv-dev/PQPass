namespace PQPass.App.Services;

/// <summary>Puts secrets on the clipboard and removes them again (FR-005, CR-012).</summary>
public interface IClipboardService
{
    /// <summary>
    /// Puts <paramref name="secret"/> on the clipboard and schedules its removal after <paramref name="ttl"/>.
    /// A newer call cancels the timer of the previous one.
    /// </summary>
    Task SetSecretAsync(string secret, TimeSpan ttl);

    /// <summary>Clears the clipboard only if its text equals <paramref name="secret"/>; anything else is left alone.</summary>
    Task ClearIfMatchesAsync(string secret);

    /// <summary>Clears the clipboard unconditionally.</summary>
    Task ClearNowAsync();
}
