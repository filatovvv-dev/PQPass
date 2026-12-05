namespace PQPass.Core.Crypto;

/// <summary>A password-based key derivation function that produces the 32-byte KEK (ToR CR-001).</summary>
public interface IKdf
{
    /// <summary>Derives a 32-byte key from the master password.</summary>
    /// <param name="password">The UTF-8 bytes of the master password, without a BOM (CR-001).</param>
    /// <param name="salt">The salt.</param>
    /// <param name="memoryKiB">The memory cost in KiB.</param>
    /// <param name="iterations">The number of passes.</param>
    /// <param name="parallelism">The degree of parallelism.</param>
    /// <returns>A new 32-byte array. The caller owns it and must zero it after use.</returns>
    byte[] DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, uint memoryKiB, uint iterations, uint parallelism);
}
