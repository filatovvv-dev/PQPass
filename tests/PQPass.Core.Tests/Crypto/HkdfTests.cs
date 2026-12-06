using PQPass.Core.Crypto;
using Xunit;

namespace PQPass.Core.Tests.Crypto;

public class HkdfTests
{
    private static readonly byte[] Ikm = Enumerable.Repeat((byte)0x0b, 22).ToArray();
    private static readonly byte[] Salt = Convert.FromHexString("000102030405060708090a0b0c");
    private static readonly byte[] Info = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9");

    [Fact]
    public void DeriveKey_SameInputs_ReturnsSameOutput()
    {
        Assert.Equal(Derive(), Derive());
    }

    [Fact]
    public void DeriveKey_DifferentInfo_ReturnsDifferentKey()
    {
        Assert.NotEqual(Derive(), Derive(info: [0x01]));
    }

    [Fact]
    public void DeriveKey_DifferentSalt_ReturnsDifferentKey()
    {
        Assert.NotEqual(Derive(), Derive(salt: [0x01]));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(32)]
    [InlineData(64)]
    public void DeriveKey_ReturnsRequestedLength(int length)
    {
        Assert.Equal(length, Derive(length: length).Length);
    }

    [Fact]
    public void DeriveKey_UnsupportedLength_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Derive(length: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Derive(length: 255 * 32 + 1));
    }

    // RFC 5869, Appendix A.1, Test Case 1 (SHA-256). An independent check of HKDF-SHA256.
    [Fact]
    public void DeriveKey_MatchesRfc5869TestCase1()
    {
        byte[] okm = new HkdfSha256().DeriveKey(Ikm, Salt, Info, 42);

        Assert.Equal(
            Convert.FromHexString("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
            okm);
    }

    private static byte[] Derive(byte[]? salt = null, byte[]? info = null, int length = 42) =>
        new HkdfSha256().DeriveKey(Ikm, salt ?? Salt, info ?? Info, length);
}
