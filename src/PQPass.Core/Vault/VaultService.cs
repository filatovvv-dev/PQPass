using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PQPass.Core.Crypto;

namespace PQPass.Core.Vault;

/// <summary>
/// Creates, opens and saves local <c>.kvault</c> files: <c>[header][ciphertext]</c> (ToR 6.1 to 6.3).
/// </summary>
/// <remarks>
/// <para>
/// Errors: <see cref="VaultFormatException"/> means the file is not a valid vault, including KDF parameters
/// outside the bounds of CR-001a. A <see cref="CryptographicException"/> from the authentication check
/// (a wrong password or a damaged or modified file, CR-003 and CR-003a) is passed on unchanged.
/// A missing file raises <see cref="FileNotFoundException"/>.
/// </para>
/// <para>
/// All methods are synchronous. Key material and the decrypted JSON are zeroed after use, but
/// managed strings (the master password and the entry fields) cannot be zeroed.
/// </para>
/// </remarks>
public static class VaultService
{
    // CR-001a bounds for the KDF parameters read from a file.
    private const uint MinMemoryKiB = 16;
    private const uint MaxMemoryKiB = 2097152;
    private const uint MinIterations = 1;
    private const uint MaxIterations = 64;
    private const uint MinParallelism = 1;
    private const uint MaxParallelism = 64;

    // Rejects unpaired surrogates instead of silently replacing them, so different passwords cannot collide.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    /// <summary>Creates a new empty vault file.</summary>
    /// <param name="path">The file to create. Its directory must exist, and the file must not.</param>
    /// <param name="masterPassword">The master password.</param>
    /// <exception cref="IOException">The file already exists, or it cannot be written.</exception>
    public static void Create(string path, string masterPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(masterPassword);

        // Fail before the expensive key derivation. WriteAtomically checks again.
        if (File.Exists(path))
        {
            throw new IOException("The vault file already exists.");
        }

        VaultHeader header = VaultHeader.CreateNew(
            RandomNumberGenerator.GetBytes(16),
            RandomNumberGenerator.GetBytes(12));

        WriteVault(path, header, [], masterPassword, overwrite: false);
    }

    /// <summary>Opens a vault and decrypts its entries.</summary>
    /// <param name="path">The vault file.</param>
    /// <param name="masterPassword">The master password.</param>
    /// <returns>The decrypted entries.</returns>
    /// <exception cref="FileNotFoundException">The file does not exist.</exception>
    /// <exception cref="VaultFormatException">The file is not a valid vault or its KDF parameters are out of bounds.</exception>
    /// <exception cref="CryptographicException">Authentication failed: wrong password or damaged file.</exception>
    public static IReadOnlyList<VaultEntry> Open(string path, string masterPassword)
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

            return Deserialize(jsonBytes).Entries;
        }
        finally
        {
            Zero(passwordBytes);
            Zero(kek);
            Zero(payloadKey);
            Zero(jsonBytes);
        }
    }

    /// <summary>
    /// Replaces the entries of an existing vault. The KDF salt and parameters are kept, and a new random
    /// nonce is used for every save, as AES-GCM requires (CR-002).
    /// </summary>
    /// <remarks>
    /// The existing payload is not decrypted. The caller must pass the password of the vault; a different
    /// password re-encrypts the vault under that password.
    /// </remarks>
    /// <param name="path">The existing vault file.</param>
    /// <param name="entries">The entries to store.</param>
    /// <param name="masterPassword">The master password.</param>
    /// <exception cref="FileNotFoundException">The file does not exist.</exception>
    /// <exception cref="VaultFormatException">The existing file has an invalid header or out-of-bounds KDF parameters.</exception>
    public static void Save(string path, IReadOnlyList<VaultEntry> entries, string masterPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(masterPassword);

        VaultHeader existing = ReadHeader(path);
        ValidateProfiles(existing);
        ValidateKdfBounds(existing);

        VaultHeader header = existing.WithPayloadNonce(RandomNumberGenerator.GetBytes(12));
        WriteVault(path, header, entries, masterPassword, overwrite: true);
    }

    // Shared by Create and Save. The header carries the salt, the KDF parameters and the fresh nonce.
    private static void WriteVault(
        string path,
        VaultHeader header,
        IReadOnlyList<VaultEntry> entries,
        string masterPassword,
        bool overwrite)
    {
        byte[]? passwordBytes = null;
        byte[]? kek = null;
        byte[]? payloadKey = null;
        byte[]? jsonBytes = null;
        try
        {
            jsonBytes = JsonSerializer.SerializeToUtf8Bytes(new VaultDocument { Entries = [.. entries] }, JsonOptions);
            passwordBytes = StrictUtf8.GetBytes(masterPassword);
            kek = new Argon2idKdf().DeriveKey(passwordBytes, header.KdfSalt, header.KdfMCost, header.KdfTCost, header.KdfPCost);
            payloadKey = PayloadKey.DerivePayloadKey(kek);
            byte[] aad = header.SerializeForAad();
            (byte[] ciphertext, byte[] tag) = new PayloadCipher().Encrypt(jsonBytes, payloadKey, header.PayloadNonce, aad);

            WriteAtomically(path, header.WithPayloadTag(tag).Serialize(), ciphertext, overwrite);
        }
        finally
        {
            Zero(passwordBytes);
            Zero(kek);
            Zero(payloadKey);
            Zero(jsonBytes);
        }
    }

    // Writes a temporary file next to the target and then moves it into place, so a crash or a full
    // disk cannot leave a half-written vault behind.
    private static void WriteAtomically(string path, byte[] header, byte[] ciphertext, bool overwrite)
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

            File.Move(tempPath, path, overwrite);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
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

    private static VaultHeader ReadHeader(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return VaultHeader.ReadFrom(stream);
    }

    // CR-006: a file with an unknown profile is rejected before anything is derived or decrypted.
    // This runs before ValidateKdfBounds: the bounds are only meaningful for the profile they belong to.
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
            // Unknown properties are ignored by default, which keeps older code working with newer files.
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

    private static void Zero(byte[]? buffer)
    {
        if (buffer is not null)
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
