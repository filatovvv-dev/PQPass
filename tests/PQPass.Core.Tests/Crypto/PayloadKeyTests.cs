using System.Security.Cryptography;
using System.Text;
using PQPass.Core.Crypto;
using Xunit;

namespace PQPass.Core.Tests.Crypto;

public class PayloadKeyTests
{
    // Fixed non-secret test values.
    private static readonly byte[] Kek = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

    [Fact]
    public void DerivePayloadKey_SameKek_ReturnsSameKey()
    {
        Assert.Equal(PayloadKey.DerivePayloadKey(Kek), PayloadKey.DerivePayloadKey(Kek));
    }

    [Fact]
    public void DerivePayloadKey_DifferentKek_ReturnsDifferentKey()
    {
        byte[] otherKek = new byte[32];

        Assert.NotEqual(PayloadKey.DerivePayloadKey(Kek), PayloadKey.DerivePayloadKey(otherKek));
    }

    [Fact]
    public void DerivePayloadKey_Returns32Bytes()
    {
        Assert.Equal(32, PayloadKey.DerivePayloadKey(Kek).Length);
    }

    [Fact]
    public void DerivePayloadKey_DiffersFromKek()
    {
        Assert.NotEqual(Kek, PayloadKey.DerivePayloadKey(Kek));
    }

    // CR-002a: salt = "pqpass-payload", info = "aes-256-gcm", L = 32, checked against the framework API directly.
    [Fact]
    public void DerivePayloadKey_UsesSaltAndInfoFromCr002a()
    {
        byte[] expected = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            Kek,
            32,
            Encoding.UTF8.GetBytes("pqpass-payload"),
            Encoding.UTF8.GetBytes("aes-256-gcm"));

        Assert.Equal(expected, PayloadKey.DerivePayloadKey(Kek));
    }
}
