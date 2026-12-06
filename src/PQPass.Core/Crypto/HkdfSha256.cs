using System.Security.Cryptography;

namespace PQPass.Core.Crypto;

/// <summary><see cref="IHkdf"/> based on HKDF-SHA256 (RFC 5869) from <see cref="HKDF"/>.</summary>
public sealed class HkdfSha256 : IHkdf
{
    // RFC 5869: the output is limited to 255 hash blocks.
    private const int MaxLength = 255 * 32;

    /// <inheritdoc />
    public byte[] DeriveKey(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int length)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(length, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, MaxLength);

        byte[] output = new byte[length];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, output, salt, info);
        return output;
    }
}
