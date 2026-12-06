using System.Text;

namespace PQPass.Core.Crypto;

/// <summary>Derives the payload encryption key from the KEK.</summary>
public static class PayloadKey
{
    private const int Length = 32;

    private static readonly byte[] Salt = Encoding.ASCII.GetBytes("pqpass-payload");
    private static readonly byte[] Info = Encoding.ASCII.GetBytes("aes-256-gcm");

    /// <summary>
    /// Derives the AES-256-GCM payload key: <c>HKDF-SHA256(IKM = KEK, salt = "pqpass-payload",
    /// info = "aes-256-gcm", L = 32)</c> (ToR CR-002a and section 6.3).
    /// </summary>
    /// <param name="kek">The key encryption key. The KEK itself is never used to encrypt data (CR-002a).</param>
    /// <returns>A new 32-byte key. The caller must zero it after use.</returns>
    public static byte[] DerivePayloadKey(ReadOnlySpan<byte> kek) => DerivePayloadKey(kek, new HkdfSha256());

    /// <summary>Derives the payload key with the given HKDF implementation (CR-002a).</summary>
    /// <param name="kek">The key encryption key.</param>
    /// <param name="hkdf">The HKDF implementation.</param>
    /// <returns>A new 32-byte key. The caller must zero it after use.</returns>
    public static byte[] DerivePayloadKey(ReadOnlySpan<byte> kek, IHkdf hkdf)
    {
        ArgumentNullException.ThrowIfNull(hkdf);

        return hkdf.DeriveKey(kek, Salt, Info, Length);
    }
}
