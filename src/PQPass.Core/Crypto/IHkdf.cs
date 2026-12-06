namespace PQPass.Core.Crypto;

/// <summary>A key derivation function in the HKDF style (RFC 5869) used to derive working keys from the KEK (ToR CR-002a).</summary>
public interface IHkdf
{
    /// <summary>Derives a key from input keying material.</summary>
    /// <param name="ikm">The input keying material, for example the KEK.</param>
    /// <param name="salt">The salt.</param>
    /// <param name="info">The context and application specific information.</param>
    /// <param name="length">The output length in bytes.</param>
    /// <returns>A new array of <paramref name="length"/> bytes. The caller owns it and must zero it after use.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The length is not supported.</exception>
    byte[] DeriveKey(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int length);
}
