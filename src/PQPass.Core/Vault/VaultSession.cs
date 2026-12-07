using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PQPass.Core.Crypto;

namespace PQPass.Core.Vault;

/// <summary>
/// An unlocked vault. The master password is verified once, in <see cref="Open"/>, and is not kept;
/// <see cref="Save"/> reuses the keys derived there, so it cannot re-encrypt the vault under another password.
/// </summary>
/// <remarks>
/// <para>
/// This is a layer on top of <see cref="VaultService"/>, whose <c>Save</c> trusts the password it is given.
/// Errors follow the same contract as <see cref="VaultService.Open"/>.
/// </para>
/// <para>
/// Dispose the session as soon as the vault is locked: it zeroes the KEK and the payload key. Managed
/// strings of the entries cannot be zeroed. The session does not detect that the file was changed by
/// someone else after it was opened.
/// </para>
/// <para>Members are guarded by a lock, so calls from several threads are serialized.</para>
/// </remarks>
public sealed class VaultSession : IDisposable
{
    // CR-001a bounds for the KDF parameters read from a file. Same values as in VaultService.
    private const uint MinMemoryKiB = 16;
    private const uint MaxMemoryKiB = 2097152;
    private const uint MinIterations = 1;
    private const uint MaxIterations = 64;
    private const uint MinParallelism = 1;
    private const uint MaxParallelism = 64;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private readonly object _sync = new();
    private readonly string _path;
    private readonly byte[] _kek;
    private readonly byte[] _payloadKey;
    private VaultHeader _header;
    private IReadOnlyList<VaultEntry> _entries;
    private bool _disposed;

    private VaultSession(string path, VaultHeader header, byte[] kek, byte[] payloadKey, IReadOnlyList<VaultEntry> entries)
    {
        _path = path;
        _header = header;
        _kek = kek;
        _payloadKey = payloadKey;
        _entries = entries;
    }

    /// <summary>Gets a copy of the current decrypted entries. Changing the copy does not change the session.</summary>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    public IReadOnlyList<VaultEntry> Entries
    {
        get
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return Copy(_entries);
            }
        }
    }

    /// <summary>Opens a vault like <see cref="VaultService.Open"/> and keeps the derived keys in the session.</summary>
    /// <param name="path">The vault file.</param>
    /// <param name="masterPassword">The master password. It is not stored.</param>
    /// <returns>The unlocked session. The caller must dispose it.</returns>
    /// <exception cref="FileNotFoundException">The file does not exist.</exception>
    /// <exception cref="VaultFormatException">The file is not a valid vault or its KDF parameters are out of bounds (CR-001a).</exception>
    /// <exception cref="CryptographicException">Authentication failed: wrong password or damaged file.</exception>
    public static VaultSession Open(string path, string masterPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(masterPassword);

        (VaultHeader header, byte[] ciphertext) = ReadFile(path);
        ValidateProfiles(header);
        ValidateKdfBounds(header);

        byte[]? passwordBytes = null;
        byte[]? kek = null;
        byte[]? payloadKey = null;
        byte[]? jsonBytes = null;
        try
        {
            passwordBytes = StrictUtf8.GetBytes(masterPassword);
            kek = new Argon2idKdf().DeriveKey(passwordBytes, header.KdfSalt, header.KdfMCost, header.KdfTCost, header.KdfPCost);
            payloadKey = PayloadKey.DerivePayloadKey(kek);
            byte[] aad = header.SerializeForAad();
            jsonBytes = new PayloadCipher().Decrypt(ciphertext, header.PayloadTag, payloadKey, header.PayloadNonce, aad);

            var session = new VaultSession(path, header, kek, payloadKey, Deserialize(jsonBytes).Entries);

            // The session owns the keys now; the finally block must not zero them.
            kek = null;
            payloadKey = null;
            return session;
        }
        finally
        {
            // On any failure the keys are still ours and are zeroed here.
            Zero(passwordBytes);
            Zero(jsonBytes);
            Zero(kek);
            Zero(payloadKey);
        }
    }

    /// <summary>
    /// Replaces the entries in the vault file with a new random nonce, using the keys derived in
    /// <see cref="Open"/>. If saving fails, the session keeps its previous entries and stays usable.
    /// </summary>
    /// <param name="entries">The entries to store. They are copied.</param>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="IOException">The file cannot be written.</exception>
    public void Save(IReadOnlyList<VaultEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            IReadOnlyList<VaultEntry> snapshot = Copy(entries);
            byte[]? jsonBytes = null;
            try
            {
                jsonBytes = JsonSerializer.SerializeToUtf8Bytes(new VaultDocument { Entries = [.. snapshot] }, JsonOptions);
                VaultHeader header = _header.WithPayloadNonce(RandomNumberGenerator.GetBytes(12));
                byte[] aad = header.SerializeForAad();
                (byte[] ciphertext, byte[] tag) = new PayloadCipher().Encrypt(jsonBytes, _payloadKey, header.PayloadNonce, aad);
                VaultHeader written = header.WithPayloadTag(tag);

                WriteAtomically(_path, written.Serialize(), ciphertext);

                // The state changes only after the file has been written.
                _header = written;
                _entries = snapshot;
            }
            finally
            {
                Zero(jsonBytes);
            }
        }
    }

    /// <summary>Zeroes the KEK and the payload key and drops the entries. Calling it again does nothing.</summary>
    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            try
            {
                Zero(_kek);
                Zero(_payloadKey);
            }
            finally
            {
                _entries = [];
            }
        }
    }

    private static List<VaultEntry> Copy(IReadOnlyList<VaultEntry> entries)
    {
        var copy = new List<VaultEntry>(entries.Count);
        foreach (VaultEntry entry in entries)
        {
            ArgumentNullException.ThrowIfNull(entry);
            copy.Add(new VaultEntry
            {
                Id = entry.Id,
                Title = entry.Title,
                Username = entry.Username,
                Password = entry.Password,
                Url = entry.Url,
                Notes = entry.Notes,
            });
        }

        return copy;
    }

    private static (VaultHeader Header, byte[] Ciphertext) ReadFile(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        VaultHeader header = VaultHeader.ReadFrom(stream);

        long remaining = stream.Length - stream.Position;
        if (remaining > Array.MaxLength)
        {
            throw new VaultFormatException("Payload is too large");
        }

        byte[] ciphertext = new byte[remaining];
        stream.ReadExactly(ciphertext);
        return (header, ciphertext);
    }

    // CR-006: a file with an unknown profile is rejected before anything is derived or decrypted.
    // Same checks as in VaultService.
    private static void ValidateProfiles(VaultHeader header)
    {
        CheckProfile("kdf_profile", header.KdfProfile, "argon2id-v1");
        CheckProfile("cipher_profile", header.CipherProfile, "aes-256-gcm");
        CheckProfile("pqc_extension", header.PqcExtension, "none");
    }

    private static void CheckProfile(string field, string actual, string expected)
    {
        if (!string.Equals(actual, expected, StringComparison.Ordinal))
        {
            // The value comes from the file and can be up to 65535 bytes long, so it is shortened.
            string shown = actual.Length > 64 ? actual[..64] + "..." : actual;
            throw new VaultFormatException($"{field} = '{shown}' is not supported; expected '{expected}'");
        }
    }

    // CR-001a: runs before Argon2id, so a forged file cannot request huge memory or trivial cost.
    private static void ValidateKdfBounds(VaultHeader header)
    {
        CheckRange("kdf_m_cost", header.KdfMCost, MinMemoryKiB, MaxMemoryKiB);
        CheckRange("kdf_t_cost", header.KdfTCost, MinIterations, MaxIterations);
        CheckRange("kdf_p_cost", header.KdfPCost, MinParallelism, MaxParallelism);
    }

    private static void CheckRange(string field, uint value, uint min, uint max)
    {
        if (value < min || value > max)
        {
            throw new VaultFormatException($"{field} = {value} is outside the allowed range {min}..{max}");
        }
    }

    private static VaultDocument Deserialize(byte[] jsonBytes)
    {
        try
        {
            VaultDocument document = JsonSerializer.Deserialize<VaultDocument>(jsonBytes, JsonOptions)
                ?? throw new VaultFormatException("Payload is empty");

            // A JSON null for "entries" bypasses the property initializer.
            return document.Entries is null
                ? throw new VaultFormatException("Payload has no entries list")
                : document;
        }
        catch (JsonException ex)
        {
            // The message of a JsonException has a position but no payload content.
            throw new VaultFormatException("Payload is not valid vault JSON", ex);
        }
    }

    // Writes a temporary file next to the target and then moves it into place, so a crash or a full
    // disk cannot leave a half-written vault behind.
    private static void WriteAtomically(string path, byte[] header, byte[] ciphertext)
    {
        string tempPath = $"{path}.{Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}.tmp";
        try
        {
            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(header);
                stream.Write(ciphertext);
                stream.Flush(flushToDisk: true);
            }

            File.Move(tempPath, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }

    private static void Zero(byte[]? buffer)
    {
        if (buffer is not null)
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
