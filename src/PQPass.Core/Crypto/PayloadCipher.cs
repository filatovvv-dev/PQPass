using System.Security.Cryptography;

namespace PQPass.Core.Crypto;

/// <summary>AES-256-GCM encryption of the vault payload (ToR CR-002, CR-003, CR-003a).</summary>
/// <remarks>
/// The caller supplies a unique 12-byte nonce for every encryption with the same key (CR-002) and the
/// AAD described in CR-003a. This class never logs or retains keys, nonces or plaintext.
/// </remarks>
public sealed class PayloadCipher
{
    /// <summary>The required key size in bytes.</summary>
    public const int KeySize = 32;

    /// <summary>The required nonce size in bytes.</summary>
    public const int NonceSize = 12;

    /// <summary>The authentication tag size in bytes.</summary>
    public const int TagSize = 16;

    /// <summary>Encrypts and authenticates data.</summary>
    /// <param name="plaintext">The data to encrypt; may be empty.</param>
    /// <param name="key">The 32-byte key.</param>
    /// <param name="nonce">The 12-byte nonce, unique for this key.</param>
    /// <param name="aad">The additional authenticated data; may be empty.</param>
    /// <returns>The ciphertext, which has the length of the plaintext, and the 16-byte tag.</returns>
    /// <exception cref="ArgumentException">The key or nonce has a wrong length.</exception>
    public (byte[] Ciphertext, byte[] Tag) Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad)
    {
        ValidateKeyAndNonce(key, nonce);

        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagSize];

        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);

        return (ciphertext, tag);
    }

    /// <summary>Verifies the tag and decrypts data.</summary>
    /// <param name="ciphertext">The encrypted data; may be empty.</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="key">The 32-byte key.</param>
    /// <param name="nonce">The 12-byte nonce used for encryption.</param>
    /// <param name="aad">The additional authenticated data used for encryption.</param>
    /// <returns>The plaintext. The caller owns it and must zero it after use.</returns>
    /// <exception cref="ArgumentException">The key, nonce or tag has a wrong length.</exception>
    /// <exception cref="CryptographicException">
    /// Authentication failed (wrong key, nonce, tag, AAD or damaged ciphertext). It is deliberately not
    /// caught here, and no partial plaintext is returned.
    /// </exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad)
    {
        ValidateKeyAndNonce(key, nonce);
        if (tag.Length != TagSize)
        {
            throw new ArgumentException($"Tag must be {TagSize} bytes.", nameof(tag));
        }

        byte[] plaintext = new byte[ciphertext.Length];

        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);

        return plaintext;
    }

    private static void ValidateKeyAndNonce(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException($"Key must be {KeySize} bytes.", nameof(key));
        }

        if (nonce.Length != NonceSize)
        {
            throw new ArgumentException($"Nonce must be {NonceSize} bytes.", nameof(nonce));
        }
    }
}
