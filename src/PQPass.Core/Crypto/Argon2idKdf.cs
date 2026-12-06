using System.Security.Cryptography;
using Konscious.Security.Cryptography;

namespace PQPass.Core.Crypto;

/// <summary><see cref="IKdf"/> based on Argon2id (RFC 9106).</summary>
public sealed class Argon2idKdf : IKdf
{
    private const int KeySize = 32;
    private const int MinSaltSize = 8;
    private const uint MinMemoryKiBPerLane = 8;

    /// <inheritdoc />
    /// <exception cref="ArgumentOutOfRangeException">A parameter is outside the supported range.</exception>
    public byte[] DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, uint memoryKiB, uint iterations, uint parallelism)
    {
        // The library takes int values, so larger uint values must not wrap around.
        ArgumentOutOfRangeException.ThrowIfLessThan(parallelism, 1u);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(parallelism, (uint)int.MaxValue);
        ArgumentOutOfRangeException.ThrowIfLessThan(iterations, 1u);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(iterations, (uint)int.MaxValue);
        ArgumentOutOfRangeException.ThrowIfLessThan((ulong)memoryKiB, (ulong)MinMemoryKiBPerLane * parallelism, nameof(memoryKiB));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(memoryKiB, (uint)int.MaxValue);
        ArgumentOutOfRangeException.ThrowIfLessThan(salt.Length, MinSaltSize, nameof(salt));

        byte[] passwordCopy = password.ToArray();
        byte[] saltCopy = salt.ToArray();
        try
        {
            using var argon2 = new Argon2id(passwordCopy)
            {
                Salt = saltCopy,
                MemorySize = (int)memoryKiB,
                Iterations = (int)iterations,
                DegreeOfParallelism = (int)parallelism,
            };

            return argon2.GetBytes(KeySize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordCopy);
            CryptographicOperations.ZeroMemory(saltCopy);
        }
    }
}
