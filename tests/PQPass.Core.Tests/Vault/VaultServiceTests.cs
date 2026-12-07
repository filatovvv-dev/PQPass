using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using PQPass.Core.Vault;
using Xunit;

namespace PQPass.Core.Tests.Vault;

public sealed class VaultServiceTests : IDisposable
{
    // Fixed test passwords, not real secrets.
    private const string Password = "correct horse battery staple";
    private const string WrongPassword = "Tr0ub4dor&3";

    // Offsets in a header written with the default profiles (ToR 6.2).
    private const int SaltOffset = 8 + 4 + 2 + 11; // magic, format_version, kdf_profile_len, "argon2id-v1"
    private const int MCostOffset = SaltOffset + 16;

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "pqpass-tests-" + Guid.NewGuid().ToString("N"));

    public VaultServiceTests()
    {
        Directory.CreateDirectory(_directory);
    }

    public void Dispose()
    {
        Directory.Delete(_directory, recursive: true);
    }

    // Group 1: happy path

    [Fact]
    public void CreateEmpty_CreatesFile_OpenReturnsZeroEntries()
    {
        string path = NewPath();

        VaultService.Create(path, Password);

        Assert.True(File.Exists(path));
        Assert.Empty(VaultService.Open(path, Password));
    }

    [Fact]
    public void CreateWithEntries_SaveThenOpen_ReturnsSameEntries()
    {
        string path = NewPath();
        VaultService.Create(path, Password);
        VaultEntry[] entries = [SampleEntry("one"), SampleEntry("two")];

        VaultService.Save(path, entries, Password);
        IReadOnlyList<VaultEntry> opened = VaultService.Open(path, Password);

        AssertSameEntries(entries, opened);
    }

    [Fact]
    public void SaveOverwritesExistingFile()
    {
        string path = NewPath();
        VaultService.Create(path, Password);

        VaultEntry[] last = [SampleEntry("second"), SampleEntry("third")];

        VaultService.Save(path, [SampleEntry("first")], Password);
        VaultService.Save(path, last, Password);

        AssertSameEntries(last, VaultService.Open(path, Password));
        Assert.Equal(new[] { path }, Directory.GetFiles(_directory));
    }

    [Fact]
    public void SaveUsesNewNonceEveryTime()
    {
        string path = NewPath();
        VaultService.Create(path, Password);
        byte[] created = ReadHeader(path).PayloadNonce;

        VaultService.Save(path, [SampleEntry("a")], Password);
        byte[] saved1 = ReadHeader(path).PayloadNonce;
        VaultService.Save(path, [SampleEntry("a")], Password);
        byte[] saved2 = ReadHeader(path).PayloadNonce;

        Assert.NotEqual(created, saved1);
        Assert.NotEqual(saved1, saved2);
    }

    // Group 2: wrong password and damage

    [Fact]
    public void Open_WrongPassword_ThrowsCryptographicException()
    {
        string path = NewPath();
        VaultService.Create(path, Password);

        // The call must throw; any returned list, even an empty one, would fail the assertion.
        Assert.ThrowsAny<CryptographicException>(() => VaultService.Open(path, WrongPassword));
    }

    [Fact]
    public void Open_TamperedCiphertext_ThrowsCryptographicException()
    {
        string path = NewPath();
        VaultService.Create(path, Password);
        Tamper(path, ReadHeader(path).GetSerializedSize() + 5);

        Assert.ThrowsAny<CryptographicException>(() => VaultService.Open(path, Password));
    }

    [Fact]
    public void Open_TamperedPayloadTag_ThrowsCryptographicException()
    {
        string path = NewPath();
        VaultService.Create(path, Password);
        // payload_tag is followed only by extension_len (4 bytes), which is 0 in v1.0.
        Tamper(path, ReadHeader(path).GetSerializedSize() - 4 - 16);

        Assert.ThrowsAny<CryptographicException>(() => VaultService.Open(path, Password));
    }

    [Fact]
    public void Open_TamperedKdfSalt_ThrowsCryptographicException()
    {
        string path = NewPath();
        VaultService.Create(path, Password);
        Tamper(path, SaltOffset);

        Assert.ThrowsAny<CryptographicException>(() => VaultService.Open(path, Password));
    }

    // Group 3: AAD (CR-003a)

    [Fact]
    public void Open_TamperedKdfCost_ThrowsCryptographicException()
    {
        string path = NewPath();
        VaultService.Create(path, Password);
        byte[] bytes = File.ReadAllBytes(path);
        Assert.Equal(262144u, BitConverter.ToUInt32(bytes, MCostOffset));
        // 262144 -> 262145: inside the bounds of CR-001a, so only the AAD can reveal the change.
        Tamper(path, MCostOffset, newValue: 0x01);

        Assert.Equal(262145u, BitConverter.ToUInt32(File.ReadAllBytes(path), MCostOffset));
        Assert.ThrowsAny<CryptographicException>(() => VaultService.Open(path, Password));
    }

    [Fact]
    public void Open_TamperedPqcExtension_ThrowsVaultFormatException()
    {
        string path = NewPath();
        VaultService.Create(path, Password);
        byte[] bytes = File.ReadAllBytes(path);
        int offset = bytes.AsSpan(0, ReadHeader(path).GetSerializedSize()).IndexOf("none"u8);
        Assert.True(offset > 0);
        "noNe"u8.CopyTo(bytes.AsSpan(offset));
        File.WriteAllBytes(path, bytes);

        // CR-006: an unknown profile is rejected before decryption, not by the GCM tag.
        VaultFormatException ex = Assert.Throws<VaultFormatException>(() => VaultService.Open(path, Password));

        Assert.Contains("pqc_extension", ex.Message);
        Assert.Contains("noNe", ex.Message);
    }

    // With CR-006 no profile name can be changed to another valid one, so the AAD is checked here through
    // extension_data: it does not feed the key derivation and the file stays structurally valid.
    [Fact]
    public void Open_TamperedExtensionData_ThrowsCryptographicException()
    {
        string path = NewPath();
        VaultService.Create(path, Password);
        byte[] bytes = File.ReadAllBytes(path);
        int headerSize = ReadHeader(path).GetSerializedSize();
        byte[] header = bytes[..headerSize];
        byte[] ciphertext = bytes[headerSize..];
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(headerSize - 4), 3);
        File.WriteAllBytes(path, [.. header, 0xA1, 0xA2, 0xA3, .. ciphertext]);

        Assert.Equal(3, ReadHeader(path).ExtensionData.Length);
        Assert.ThrowsAny<CryptographicException>(() => VaultService.Open(path, Password));
    }

    // Group 6: CR-006 profile validation

    [Fact]
    public void Open_UnknownKdfProfile_ThrowsVaultFormatException()
    {
        VaultFormatException ex = OpenWithProfiles("scrypt-v1", "aes-256-gcm", "none");

        Assert.Contains("kdf_profile", ex.Message);
        Assert.Contains("scrypt-v1", ex.Message);
    }

    [Fact]
    public void Open_UnknownCipherProfile_ThrowsVaultFormatException()
    {
        VaultFormatException ex = OpenWithProfiles("argon2id-v1", "aes-128-cbc", "none");

        Assert.Contains("cipher_profile", ex.Message);
        Assert.Contains("aes-128-cbc", ex.Message);
    }

    [Fact]
    public void Open_UnknownPqcExtension_ThrowsVaultFormatException()
    {
        VaultFormatException ex = OpenWithProfiles("argon2id-v1", "aes-256-gcm", "ml-kem-768");

        Assert.Contains("pqc_extension", ex.Message);
        Assert.Contains("ml-kem-768", ex.Message);
    }

    [Fact]
    public void Open_KnownProfiles_ProceedsToDecryption()
    {
        string path = NewPath();
        WriteForgedVault(path, "argon2id-v1", "aes-256-gcm", "none", m: 16, t: 1, p: 1);

        // The profiles are accepted, so the failure comes from the tag check.
        Assert.ThrowsAny<CryptographicException>(() => VaultService.Open(path, Password));
    }

    [Fact]
    public void Save_UnknownKdfProfile_ThrowsVaultFormatException()
    {
        string path = NewPath();
        WriteForgedVault(path, "scrypt-v1", "aes-256-gcm", "none", m: 16, t: 1, p: 1);
        byte[] before = File.ReadAllBytes(path);

        VaultFormatException ex = Assert.Throws<VaultFormatException>(() => VaultService.Save(path, [], Password));

        Assert.Contains("kdf_profile", ex.Message);
        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.Equal(new[] { path }, Directory.GetFiles(_directory));
    }

    [Fact]
    public void Open_ProfilesCheckedBeforeKdfBounds()
    {
        // Both the profile and m = 8 are invalid; the profile must be reported first.
        VaultFormatException ex = OpenWithProfiles("unknown", "aes-256-gcm", "none", m: 8);

        Assert.Contains("kdf_profile", ex.Message);
        Assert.DoesNotContain("kdf_m_cost", ex.Message);
    }

    // Group 4: CR-001a bounds

    [Fact]
    public void Open_KdfMCostTooSmall_ThrowsVaultFormatException()
    {
        VaultFormatException ex = OpenWithCosts(m: 8, t: 3, p: 4);

        Assert.Contains("kdf_m_cost", ex.Message);
        Assert.Contains("8", ex.Message);
    }

    [Fact]
    public void Open_KdfMCostTooLarge_ThrowsVaultFormatException()
    {
        VaultFormatException ex = OpenWithCosts(m: 2097153, t: 3, p: 4);

        Assert.Contains("kdf_m_cost", ex.Message);
        Assert.Contains("2097153", ex.Message);
    }

    [Fact]
    public void Open_KdfTCostTooLarge_ThrowsVaultFormatException()
    {
        VaultFormatException ex = OpenWithCosts(m: 262144, t: 65, p: 4);

        Assert.Contains("kdf_t_cost", ex.Message);
    }

    [Fact]
    public void Open_KdfPCostZero_ThrowsVaultFormatException()
    {
        VaultFormatException ex = OpenWithCosts(m: 262144, t: 3, p: 0);

        Assert.Contains("kdf_p_cost", ex.Message);
    }

    [Theory]
    [InlineData(15u, 3u, 4u)]
    [InlineData(uint.MaxValue, 3u, 4u)]
    [InlineData(262144u, 0u, 4u)]
    [InlineData(262144u, uint.MaxValue, 4u)]
    [InlineData(262144u, 3u, 65u)]
    [InlineData(262144u, 3u, uint.MaxValue)]
    public void Open_KdfParamsOutsideBounds_ThrowVaultFormatException(uint m, uint t, uint p)
    {
        OpenWithCosts(m, t, p);
    }

    [Fact]
    public void Open_KdfParamsWithinBounds_ProceedsToDecryption()
    {
        string path = NewPath();
        WriteForgedVault(path, m: 16, t: 1, p: 1);

        // The lower bounds themselves are allowed: the tag check fails, not the format check.
        Assert.ThrowsAny<CryptographicException>(() => VaultService.Open(path, Password));
    }

    [Fact]
    public void Save_KdfParamsOutsideBounds_ThrowsVaultFormatException()
    {
        string path = NewPath();
        WriteForgedVault(path, m: 8, t: 3, p: 4);
        byte[] before = File.ReadAllBytes(path);

        Assert.Throws<VaultFormatException>(() => VaultService.Save(path, [], Password));
        Assert.Equal(before, File.ReadAllBytes(path));
    }

    // Group 5: invariants

    [Fact]
    public void Create_ProducesValidHeader_ThatReadsBack()
    {
        string path = NewPath();

        VaultService.Create(path, Password);

        byte[] bytes = File.ReadAllBytes(path);
        VaultHeader header = VaultHeader.ReadFrom(bytes);
        Assert.Equal(new byte[] { 0x50, 0x51, 0x50, 0x41, 0x53, 0x53, 0x00, 0x00 }, header.Magic);
        Assert.Equal(1u, header.FormatVersion);
        Assert.Equal("argon2id-v1", header.KdfProfile);
        Assert.Equal(16, header.KdfSalt.Length);
        Assert.NotEqual(new byte[16], header.KdfSalt);
        Assert.Equal(262144u, header.KdfMCost);
        Assert.Equal(3u, header.KdfTCost);
        Assert.Equal(4u, header.KdfPCost);
        Assert.Equal("aes-256-gcm", header.CipherProfile);
        Assert.Equal("none", header.PqcExtension);
        Assert.Equal(12, header.PayloadNonce.Length);
        Assert.NotEqual(new byte[16], header.PayloadTag);
        Assert.Empty(header.ExtensionData);
        // {"entries":[]} is 14 bytes, and AES-GCM adds no padding.
        Assert.Equal(14, bytes.Length - header.GetSerializedSize());
    }

    [Fact]
    public void Create_DoesNotThrowIfPathDirectoryExists()
    {
        Assert.True(Directory.Exists(_directory));

        VaultService.Create(NewPath(), Password);
    }

    [Fact]
    public void Create_ExistingFile_ThrowsAndKeepsFile()
    {
        string path = NewPath();
        File.WriteAllText(path, "do not overwrite");

        Assert.Throws<IOException>(() => VaultService.Create(path, Password));
        Assert.Equal("do not overwrite", File.ReadAllText(path));
    }

    [Fact]
    public void Open_MissingFile_ThrowsFileNotFoundException()
    {
        Assert.Throws<FileNotFoundException>(() => VaultService.Open(NewPath(), Password));
    }

    [Fact]
    public void Open_NotAVault_ThrowsVaultFormatException()
    {
        string path = NewPath();
        File.WriteAllBytes(path, Encoding.UTF8.GetBytes("this is not a vault file at all"));

        Assert.Throws<VaultFormatException>(() => VaultService.Open(path, Password));
    }

    private string NewPath() => Path.Combine(_directory, Guid.NewGuid().ToString("N") + ".kvault");

    private static VaultEntry SampleEntry(string name) => new()
    {
        Id = Guid.NewGuid().ToString(),
        Title = "Почта " + name,
        Username = name + "@example.com",
        Password = "p\"a\\ss/" + name + "\né",
        Url = "https://example.com/" + name,
        Notes = "line1\nline2",
    };

    private static void AssertSameEntries(IReadOnlyList<VaultEntry> expected, IReadOnlyList<VaultEntry> actual)
    {
        Assert.Equal(expected.Count, actual.Count);
        for (int i = 0; i < expected.Count; i++)
        {
            Assert.Equal(expected[i].Id, actual[i].Id);
            Assert.Equal(expected[i].Title, actual[i].Title);
            Assert.Equal(expected[i].Username, actual[i].Username);
            Assert.Equal(expected[i].Password, actual[i].Password);
            Assert.Equal(expected[i].Url, actual[i].Url);
            Assert.Equal(expected[i].Notes, actual[i].Notes);
        }
    }

    private static VaultHeader ReadHeader(string path) => VaultHeader.ReadFrom(File.ReadAllBytes(path));

    // Flips bits of one byte of the file, or sets it when a new value is given.
    private static void Tamper(string path, int offset, byte? newValue = null)
    {
        byte[] bytes = File.ReadAllBytes(path);
        bytes[offset] = newValue ?? (byte)(bytes[offset] ^ 0x01);
        File.WriteAllBytes(path, bytes);
    }

    // A header with the given KDF costs followed by 20 arbitrary bytes. It is not a real vault.
    private void WriteForgedVault(string path, uint m, uint t, uint p) =>
        WriteForgedVault(path, "argon2id-v1", "aes-256-gcm", "none", m, t, p);

    private void WriteForgedVault(string path, string kdfProfile, string cipherProfile, string pqcExtension, uint m, uint t, uint p)
    {
        VaultHeader header = VaultHeader.CreateNew(kdfProfile, new byte[16], m, t, p, cipherProfile, pqcExtension, new byte[12]);
        File.WriteAllBytes(path, [.. header.Serialize(), .. new byte[20]]);
    }

    private VaultFormatException OpenWithProfiles(string kdfProfile, string cipherProfile, string pqcExtension, uint m = 262144)
    {
        string path = NewPath();
        WriteForgedVault(path, kdfProfile, cipherProfile, pqcExtension, m, t: 3, p: 4);

        return Assert.Throws<VaultFormatException>(() => VaultService.Open(path, Password));
    }

    private VaultFormatException OpenWithCosts(uint m, uint t, uint p)
    {
        string path = NewPath();
        WriteForgedVault(path, m, t, p);

        return Assert.Throws<VaultFormatException>(() => VaultService.Open(path, Password));
    }
}
