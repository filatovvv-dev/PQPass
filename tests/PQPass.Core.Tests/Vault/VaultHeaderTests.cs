using System.Buffers.Binary;
using System.Text;
using PQPass.Core.Vault;
using Xunit;

namespace PQPass.Core.Tests.Vault;

public class VaultHeaderTests
{
    // Reference vector (104 bytes) for the values of task 001, generated with VaultHeader.Serialize()
    // and checked field by field against the ToR 6.2 table. It replaces the malformed vector of the task.
    private const string ReferenceHex =
        "5051504153530000" +                    // magic
        "01000000" +                            // format_version
        "0B006172676F6E3269642D7631" +          // kdf_profile
        "00000000000000000000000000000000" +    // kdf_salt
        "000004000300000004000000" +            // kdf_m_cost, kdf_t_cost, kdf_p_cost
        "0B006165732D3235362D67636D" +          // cipher_profile
        "04006E6F6E65" +                        // pqc_extension
        "0102030405060708090A0B0C" +            // payload_nonce
        "00000000000000000000000000000000" +    // payload_tag
        "00000000";                             // extension_len

    private static readonly byte[] Magic = [0x50, 0x51, 0x50, 0x41, 0x53, 0x53, 0x00, 0x00];
    private static readonly byte[] Nonce = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C];

    [Fact]
    public void ReadFrom_SerializedHeader_RoundTripsAllFields()
    {
        VaultHeader original = VaultHeader.ReadFrom(Encode());

        VaultHeader copy = VaultHeader.ReadFrom(original.Serialize());

        AssertTypicalFields(original);
        AssertEqualFields(original, copy);
    }

    [Fact]
    public void GetSerializedSize_MatchesSerializeLength()
    {
        VaultHeader header = VaultHeader.ReadFrom(Encode());

        Assert.Equal(header.GetSerializedSize(), header.Serialize().Length);
    }

    [Fact]
    public void Serialize_WritesFieldsInSpecifiedOrder()
    {
        byte[] encoded = Encode(extension: [0xAA, 0xBB, 0xCC]);

        Assert.Equal(encoded, VaultHeader.ReadFrom(encoded).Serialize());
    }

    [Fact]
    public void ReadFrom_ReferenceVector_ParsesFieldsAndSerializesBack()
    {
        byte[] vector = Convert.FromHexString(ReferenceHex);

        VaultHeader header = VaultHeader.ReadFrom(vector);

        AssertTypicalFields(header);
        Assert.Equal(vector, header.Serialize());
        Assert.Equal(vector, Encode());
    }

    [Fact]
    public void ReadFrom_MinimalValues_RoundTripsAllFields()
    {
        byte[] filledNonce = Enumerable.Repeat((byte)0xFF, 12).ToArray();
        byte[] filledTag = Enumerable.Repeat((byte)0xFF, 16).ToArray();
        VaultHeader original = VaultHeader.ReadFrom(Encode(
            kdfProfile: "a",
            mCost: 8,
            tCost: 1,
            pCost: 1,
            cipherProfile: "b",
            pqcExtension: "",
            nonce: filledNonce,
            tag: filledTag));

        VaultHeader copy = VaultHeader.ReadFrom(original.Serialize());

        AssertEqualFields(original, copy);
        Assert.Equal("a", copy.KdfProfile);
        Assert.Equal(8u, copy.KdfMCost);
        Assert.Equal(1u, copy.KdfTCost);
        Assert.Equal(1u, copy.KdfPCost);
        Assert.Equal("b", copy.CipherProfile);
        Assert.Equal("", copy.PqcExtension);
        Assert.Equal(filledNonce, copy.PayloadNonce);
        Assert.Equal(filledTag, copy.PayloadTag);
        Assert.Empty(copy.ExtensionData);
    }

    [Fact]
    public void ReadFrom_Stream_StopsAtEndOfHeader()
    {
        byte[] extension = Enumerable.Range(0, 10_000).Select(i => (byte)i).ToArray();
        byte[] encoded = Encode(extension: extension);
        using var stream = new MemoryStream([.. encoded, 0xEE]);

        VaultHeader header = VaultHeader.ReadFrom(stream);

        Assert.Equal(extension, header.ExtensionData);
        Assert.Equal(encoded.Length, stream.Position);
    }

    [Fact]
    public void WriteTo_SmallDestination_Throws()
    {
        VaultHeader header = VaultHeader.ReadFrom(Encode());

        Assert.Throws<ArgumentException>(() => header.WriteTo(new byte[header.GetSerializedSize() - 1]));
    }

    [Fact]
    public void ReadFrom_WrongMagic_Throws()
    {
        byte[] data = Encode();
        data[0] = 0x00;

        AssertFormatError(data, "Invalid magic bytes");
    }

    [Fact]
    public void ReadFrom_UnsupportedVersion_ThrowsWithVersion()
    {
        byte[] data = Encode();
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(8), 999);

        AssertFormatError(data, "999");
    }

    [Fact]
    public void ReadFrom_First50BytesOfReferenceVector_Throws()
    {
        AssertFormatError(Convert.FromHexString(ReferenceHex)[..50], "Truncated header");
    }

    [Fact]
    public void ReadFrom_EveryTruncatedPrefix_Throws()
    {
        byte[] data = Encode();

        for (int length = 0; length < data.Length; length++)
        {
            AssertFormatError(data[..length], "Truncated header");
        }
    }

    [Fact]
    public void ReadFrom_ShortSalt_Throws()
    {
        // The salt has no length field, so a 15-byte salt shifts every following field.
        AssertFormatError(Encode(salt: new byte[15]), "Truncated header");
    }

    [Fact]
    public void ReadFrom_ExtensionLengthBeyondData_Throws()
    {
        byte[] data = Encode();
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(data.Length - 4), uint.MaxValue);

        AssertFormatError(data, "Extension length");
    }

    [Fact]
    public void ReadFrom_InvalidUtf8_Throws()
    {
        byte[] data = Encode();
        data[14] = 0xFF; // First byte of kdf_profile.

        AssertFormatError(data, "UTF-8");
    }

    private static void AssertFormatError(byte[] data, string expectedMessagePart)
    {
        VaultFormatException fromSpan = Assert.Throws<VaultFormatException>(() => VaultHeader.ReadFrom(data));
        VaultFormatException fromStream = Assert.Throws<VaultFormatException>(
            () => VaultHeader.ReadFrom(new MemoryStream(data)));

        Assert.Contains(expectedMessagePart, fromSpan.Message);
        Assert.Contains(expectedMessagePart, fromStream.Message);
    }

    private static void AssertTypicalFields(VaultHeader header)
    {
        Assert.Equal(Magic, header.Magic);
        Assert.Equal(VaultHeader.CurrentFormatVersion, header.FormatVersion);
        Assert.Equal("argon2id-v1", header.KdfProfile);
        Assert.Equal(new byte[16], header.KdfSalt);
        Assert.Equal(262144u, header.KdfMCost);
        Assert.Equal(3u, header.KdfTCost);
        Assert.Equal(4u, header.KdfPCost);
        Assert.Equal("aes-256-gcm", header.CipherProfile);
        Assert.Equal("none", header.PqcExtension);
        Assert.Equal(Nonce, header.PayloadNonce);
        Assert.Equal(new byte[16], header.PayloadTag);
        Assert.Empty(header.ExtensionData);
    }

    private static void AssertEqualFields(VaultHeader expected, VaultHeader actual)
    {
        Assert.Equal(expected.Magic, actual.Magic);
        Assert.Equal(expected.FormatVersion, actual.FormatVersion);
        Assert.Equal(expected.KdfProfile, actual.KdfProfile);
        Assert.Equal(expected.KdfSalt, actual.KdfSalt);
        Assert.Equal(expected.KdfMCost, actual.KdfMCost);
        Assert.Equal(expected.KdfTCost, actual.KdfTCost);
        Assert.Equal(expected.KdfPCost, actual.KdfPCost);
        Assert.Equal(expected.CipherProfile, actual.CipherProfile);
        Assert.Equal(expected.PqcExtension, actual.PqcExtension);
        Assert.Equal(expected.PayloadNonce, actual.PayloadNonce);
        Assert.Equal(expected.PayloadTag, actual.PayloadTag);
        Assert.Equal(expected.ExtensionData, actual.ExtensionData);
    }

    // Independent encoder of the ToR 6.2 layout. Defaults are the realistic values from the task.
    private static byte[] Encode(
        string kdfProfile = "argon2id-v1",
        byte[]? salt = null,
        uint mCost = 262144,
        uint tCost = 3,
        uint pCost = 4,
        string cipherProfile = "aes-256-gcm",
        string pqcExtension = "none",
        byte[]? nonce = null,
        byte[]? tag = null,
        byte[]? extension = null)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream); // BinaryWriter is always little-endian.

        void WriteString(string value)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(value);
            writer.Write((ushort)bytes.Length);
            writer.Write(bytes);
        }

        writer.Write(Magic);
        writer.Write(VaultHeader.CurrentFormatVersion);
        WriteString(kdfProfile);
        writer.Write(salt ?? new byte[16]);
        writer.Write(mCost);
        writer.Write(tCost);
        writer.Write(pCost);
        WriteString(cipherProfile);
        WriteString(pqcExtension);
        writer.Write(nonce ?? Nonce);
        writer.Write(tag ?? new byte[16]);
        writer.Write((uint)(extension?.Length ?? 0));
        writer.Write(extension ?? []);
        writer.Flush();

        return stream.ToArray();
    }
}
