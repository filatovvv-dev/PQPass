using System.Text;
using Konscious.Security.Cryptography;
using PQPass.Core.Crypto;
using Xunit;

namespace PQPass.Core.Tests.Crypto;

public class Argon2idKdfTests
{
    // self-regression, not RFC vector. Output of Argon2idKdf for the default inputs of Derive().
    // Empty until it is generated on a machine that can restore the Argon2 package.
    private const string SelfVectorHex = "";

    private static readonly byte[] Password = Encoding.UTF8.GetBytes("correct horse battery staple");

    [Fact]
    public void DeriveKey_SameInputs_ReturnsSameOutput()
    {
        Assert.Equal(Derive(), Derive());
    }

    [Fact]
    public void DeriveKey_DifferentSalt_ReturnsDifferentOutput()
    {
        byte[] otherSalt = Enumerable.Repeat((byte)0x01, 16).ToArray();

        Assert.NotEqual(Derive(), Derive(salt: otherSalt));
    }

    [Fact]
    public void DeriveKey_DifferentMemory_ReturnsDifferentOutput()
    {
        Assert.NotEqual(Derive(memoryKiB: 65536), Derive(memoryKiB: 32768));
    }

    [Fact]
    public void DeriveKey_DifferentIterations_ReturnsDifferentOutput()
    {
        Assert.NotEqual(Derive(iterations: 2), Derive(iterations: 3));
    }

    [Fact]
    public void DeriveKey_Returns32Bytes()
    {
        Assert.Equal(32, Derive().Length);
    }

    [Fact]
    public void DeriveKey_ZeroParallelism_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>("parallelism", () => Derive(parallelism: 0));
    }

    [Fact]
    public void DeriveKey_ZeroIterations_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>("iterations", () => Derive(iterations: 0));
    }

    [Fact]
    public void DeriveKey_TooLittleMemory_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>("memoryKiB", () => Derive(memoryKiB: 1));
        Assert.Throws<ArgumentOutOfRangeException>("memoryKiB", () => Derive(memoryKiB: 31, parallelism: 4));
    }

    [Fact]
    public void DeriveKey_ShortSalt_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>("salt", () => Derive(salt: new byte[7]));
    }

    [Fact]
    public void DeriveKey_ValuesAboveInt32_Throw()
    {
        Assert.Throws<ArgumentOutOfRangeException>("parallelism", () => Derive(parallelism: uint.MaxValue));
        Assert.Throws<ArgumentOutOfRangeException>("iterations", () => Derive(iterations: uint.MaxValue));
        Assert.Throws<ArgumentOutOfRangeException>("memoryKiB", () => Derive(memoryKiB: uint.MaxValue));
    }

    [Fact(Skip = "SelfVectorHex has not been generated yet: the Argon2 package could not be restored.")]
    public void DeriveKey_MatchesSelfRegressionVector()
    {
        Assert.Equal(SelfVectorHex, Convert.ToHexString(Derive()));
    }

    // RFC 9106, section 5.3. Calls the library directly because IKdf has no secret or associated data.
    [Fact]
    public void Konscious_MatchesRfc9106Argon2idVector()
    {
        using var argon2 = new Argon2id(Filled(32, 0x01))
        {
            Salt = Filled(16, 0x02),
            KnownSecret = Filled(8, 0x03),
            AssociatedData = Filled(12, 0x04),
            MemorySize = 32,
            Iterations = 3,
            DegreeOfParallelism = 4,
        };

        byte[] tag = argon2.GetBytes(32);

        Assert.Equal(
            Convert.FromHexString("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
            tag);
    }

    private static byte[] Filled(int length, byte value) => Enumerable.Repeat(value, length).ToArray();

    private static byte[] Derive(byte[]? salt = null, uint memoryKiB = 65536, uint iterations = 2, uint parallelism = 1) =>
        new Argon2idKdf().DeriveKey(Password, salt ?? new byte[16], memoryKiB, iterations, parallelism);
}
