using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.UI.Dispatching;
using Windows.ApplicationModel.DataTransfer;

namespace PQPass.App.Services;

/// <summary>
/// <see cref="IClipboardService"/> over the Windows clipboard. The clipboard API must be used on the UI thread,
/// so all methods are called from it and the timer hops back through the <see cref="DispatcherQueue"/>.
/// </summary>
public sealed class WinClipboardService : IClipboardService, IDisposable
{
    private readonly DispatcherQueue _dispatcher;
    private CancellationTokenSource? _cts;
    private string? _lastSecret;

    public WinClipboardService(DispatcherQueue dispatcher)
    {
        _dispatcher = dispatcher;
    }

    public Task SetSecretAsync(string secret, TimeSpan ttl)
    {
        // Publish first: if the clipboard is busy and this throws, the previous timer keeps running.
        Publish(secret);

        _cts?.Cancel();
        _cts?.Dispose();
        var cts = new CancellationTokenSource();
        _cts = cts;
        _lastSecret = secret;

        if (ttl > TimeSpan.Zero && ttl != Timeout.InfiniteTimeSpan)
        {
            _ = ScheduleClearAsync(secret, ttl, cts.Token);
        }

        return Task.CompletedTask;
    }

    public async Task ClearIfMatchesAsync(string secret)
    {
        string? current = null;
        try
        {
            DataPackageView content = Clipboard.GetContent();
            if (content.Contains(StandardDataFormats.Text))
            {
                current = await content.GetTextAsync();
            }
        }
        catch (COMException)
        {
            // The clipboard is locked by another process; there is nothing safe to do.
            return;
        }

        // Not our secret any more: the user copied something else, and that must not be erased.
        if (current is null || !string.Equals(current, secret, StringComparison.Ordinal))
        {
            return;
        }

        Wipe();
        if (string.Equals(_lastSecret, secret, StringComparison.Ordinal))
        {
            _lastSecret = null;
        }
    }

    public Task ClearNowAsync()
    {
        Wipe();
        _lastSecret = null;
        return Task.CompletedTask;
    }

    /// <summary>Clears the clipboard if it still holds the last secret this service copied.</summary>
    public async Task ClearOwnSecretAsync()
    {
        if (_lastSecret is { } secret)
        {
            await ClearIfMatchesAsync(secret);
        }
    }

    /// <summary>Stops the timer. It does not touch the clipboard: see <see cref="ClearOwnSecretAsync"/>.</summary>
    public void Dispose()
    {
        _cts?.Cancel();
        _cts?.Dispose();
        _cts = null;
    }

    // The text stays out of the clipboard history and the cloud clipboard, which would keep it past the timeout.
    private static void Publish(string text)
    {
        var package = new DataPackage { RequestedOperation = DataPackageOperation.Copy };
        package.SetText(text);
        Clipboard.SetContentWithOptions(package, new ClipboardContentOptions
        {
            IsAllowedInHistory = false,
            IsRoamable = false,
        });

        try
        {
            // Keeps the content after the app exits (until the timer or the close handler clears it).
            Clipboard.Flush();
        }
        catch (COMException)
        {
            // The content is already on the clipboard; only the persistence after exit is lost.
        }
    }

    // CR-012: overwrite with random data first where the API allows it, then clear.
    private static void Wipe()
    {
        try
        {
            Publish(Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)));
        }
        catch (COMException)
        {
            // Overwriting is best effort; Clear below still runs.
        }

        Clipboard.Clear();
    }

    private async Task ScheduleClearAsync(string secret, TimeSpan ttl, CancellationToken token)
    {
        try
        {
            await Task.Delay(ttl, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        _dispatcher.TryEnqueue(async () =>
        {
            // A newer copy may have cancelled this timer while the callback was already queued.
            if (token.IsCancellationRequested)
            {
                return;
            }

            try
            {
                await ClearIfMatchesAsync(secret);
            }
            catch (Exception)
            {
                // Nothing to report from a background timer; the close handler clears the secret again.
            }
        });
    }
}
