using System.Buffers.Binary;
using PQPass.Core.Vault;
using Xunit;

namespace PQPass.Core.Tests.Vault;

public class VaultHeaderFactoryTests
{
    private static readonly byte[] Salt = Enumerable.Repeat((byte)0x11, 16).ToArray();
    private static readonly byte[] Nonce = Enumerable.Repeat((byte)0x22, 12).ToArray();
    private static readonly byte[] Tag = Enumerable.Repeat((byte)0x33, 16).ToArray();

    [Fact]
    public void CreateNew_UsesDefaultsOfToR()
    {
        VaultHeader header = VaultHeader.CreateNew(Salt, Nonce);

        Assert.Equal(new byte[] { 0x50, 0x51, 0x50, 0x41, 0x53, 0x53, 0x00, 0x00 }, header.Magic);
        Assert.Equal(1u, header.FormatVersion);
        Assert.Equal("argon2id-v1", header.KdfProfile);
        Assert.Equal(Salt, header.KdfSalt);
        Assert.Equal(262144u, header.KdfMCost);
        Assert.Equal(3u, header.KdfTCost);
        Assert.Equal(4u, header.KdfPCost);
        Assert.Equal("aes-256-gcm", header.CipherProfile);
        Assert.Equal("none", header.PqcExtension);
        Assert.Equal(Nonce, header.PayloadNonce);
        Assert.Equal(new byte[16], header.PayloadTag);
        Assert.Empty(header.ExtensionData);
    }

    [Fact]
    public void CreateNew_CopiesItsArguments()
    {
        byte[] salt = Salt.ToArray();
        VaultHeader header = VaultHeader.CreateNew(salt, Nonce);

        salt[0] ^= 0xFF;

        Assert.Equal(Salt, header.KdfSalt);
    }

    [Fact]
    public void CreateNew_WrongLengths_Throw()
    {
        Assert.Throws<ArgumentException>(() => VaultHeader.CreateNew(new byte[15], Nonce));
        Assert.Throws<ArgumentException>(() => VaultHeader.CreateNew(Salt, new byte[11]));
        Assert.Throws<ArgumentException>(() =>
            VaultHeader.CreateNew("a", new byte[17], 8, 1, 1, "b", "", Nonce));
    }

    [Fact]
    public void CreateNew_ExplicitValues_ReadBackAfterSerialize()
    {
        VaultHeader header = VaultHeader.CreateNew("x", Salt, 8, 1, 2, "y", "z", Nonce);

        VaultHeader copy = VaultHeader.ReadFrom(header.Serialize());

        Assert.Equal("x", copy.KdfProfile);
        Assert.Equal(8u, copy.KdfMCost);
        Assert.Equal(2u, copy.KdfPCost);
        Assert.Equal("y", copy.CipherProfile);
        Assert.Equal("z", copy.PqcExtension);
    }

    [Fact]
    public void WithPayloadTag_ReturnsCopyAndKeepsOriginal()
    {
        VaultHeader original = VaultHeader.CreateNew(Salt, Nonce);

        VaultHeader changed = original.WithPayloadTag(Tag);

        Assert.Equal(Tag, changed.PayloadTag);
        Assert.Equal(new byte[16], original.PayloadTag);
        Assert.Equal(Nonce, changed.PayloadNonce);
        Assert.Equal(Salt, changed.KdfSalt);
        Assert.Equal(original.KdfMCost, changed.KdfMCost);
    }

    [Fact]
    public void WithPayloadNonce_ReturnsCopyAndKeepsOriginal()
    {
        VaultHeader original = VaultHeader.CreateNew(Salt, Nonce).WithPayloadTag(Tag);
        byte[] newNonce = new byte[12];

        VaultHeader changed = original.WithPayloadNonce(newNonce);

        Assert.Equal(newNonce, changed.PayloadNonce);
        Assert.Equal(Nonce, original.PayloadNonce);
        Assert.Equal(Tag, changed.PayloadTag);
    }

    [Fact]
    public void With_WrongLengths_Throw()
    {
        VaultHeader header = VaultHeader.CreateNew(Salt, Nonce);

        Assert.Throws<ArgumentException>(() => header.WithPayloadTag(new byte[15]));
        Assert.Throws<ArgumentException>(() => header.WithPayloadNonce(new byte[13]));
    }

    [Fact]
    public void SerializeForAad_EqualsSerializeWithZeroedTag()
    {
        VaultHeader header = VaultHeader.CreateNew(Salt, Nonce).WithPayloadTag(Tag);
        byte[] full = header.Serialize();
        byte[] expected = full.ToArray();
        // payload_tag is followed only by extension_len (4 bytes), which is 0 here.
        expected.AsSpan(full.Length - 4 - 16, 16).Clear();

        byte[] aad = header.SerializeForAad();

        Assert.Equal(expected, aad);
        Assert.NotEqual(full, aad);
        Assert.Equal(Tag, header.PayloadTag);
    }

    // CR-003a: every field except payload_tag is authenticated. This checks the AAD directly, because the
    // KDF parameters and the salt also change the derived key, which would hide a missing AAD in a vault test.
    [Fact]
    public void SerializeForAad_CoversEveryFieldExceptTheTag()
    {
        byte[] baseline = Aad();

        Assert.Equal(baseline, Aad(tag: new byte[16]));
        Assert.NotEqual(baseline, Aad(m: 262145));
        Assert.NotEqual(baseline, Aad(t: 4));
        Assert.NotEqual(baseline, Aad(p: 5));
        Assert.NotEqual(baseline, Aad(salt: new byte[16]));
        Assert.NotEqual(baseline, Aad(nonce: new byte[12]));
        Assert.NotEqual(baseline, Aad(kdfProfile: "argon2id-v2"));
        Assert.NotEqual(baseline, Aad(cipherProfile: "aes-256-gcn"));
        Assert.NotEqual(baseline, Aad(pqc: "noNe"));
    }

    private static byte[] Aad(
        string kdfProfile = "argon2id-v1",
        byte[]? salt = null,
        uint m = 262144,
        uint t = 3,
        uint p = 4,
        string cipherProfile = "aes-256-gcm",
        string pqc = "none",
        byte[]? nonce = null,
        byte[]? tag = null) =>
        VaultHeader.CreateNew(kdfProfile, salt ?? Salt, m, t, p, cipherProfile, pqc, nonce ?? Nonce)
            .WithPayloadTag(tag ?? Tag)
            .SerializeForAad();

    [Fact]
    public void SerializeForAad_WithExtensionData_ZeroesOnlyTheTag()
    {
        byte[] bytes = [.. VaultHeader.CreateNew(Salt, Nonce).WithPayloadTag(Tag).Serialize(), 0xA1, 0xA2, 0xA3];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(bytes.Length - 3 - 4), 3);
        VaultHeader header = VaultHeader.ReadFrom(bytes);
        byte[] expected = bytes.ToArray();
        expected.AsSpan(bytes.Length - 3 - 4 - 16, 16).Clear();

        Assert.Equal(expected, header.SerializeForAad());
    }
}
