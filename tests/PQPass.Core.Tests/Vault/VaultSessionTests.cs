using System.Reflection;
using System.Security.Cryptography;
using PQPass.Core.Vault;
using Xunit;

namespace PQPass.Core.Tests.Vault;

public sealed class VaultSessionTests : IDisposable
{
    // Fixed test passwords, not real secrets.
    private const string Password = "correct horse battery staple";
    private const string WrongPassword = "Tr0ub4dor&3";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "pqpass-session-tests-" + Guid.NewGuid().ToString("N"));

    public VaultSessionTests()
    {
        Directory.CreateDirectory(_directory);
    }

    public void Dispose()
    {
        Directory.Delete(_directory, recursive: true);
    }

    [Fact]
    public void Open_ReturnsSessionWithEntries()
    {
        VaultEntry[] entries = [SampleEntry("one"), SampleEntry("two")];
        string path = CreateVault(entries);

        using VaultSession session = VaultSession.Open(path, Password);

        AssertSameEntries(entries, session.Entries);
    }

    [Fact]
    public void Save_UpdatesEntries()
    {
        string path = CreateVault([SampleEntry("old")]);
        VaultEntry[] updated = [SampleEntry("new1"), SampleEntry("new2"), SampleEntry("new3")];

        using (VaultSession session = VaultSession.Open(path, Password))
        {
            session.Save(updated);
            AssertSameEntries(updated, session.Entries);
        }

        AssertSameEntries(updated, VaultService.Open(path, Password));
    }

    [Fact]
    public void Save_UsesSamePasswordAsOpen()
    {
        string path = CreateVault([SampleEntry("old")]);
        VaultEntry[] updated = [SampleEntry("new")];

        using (VaultSession session = VaultSession.Open(path, Password))
        {
            session.Save(updated);
        }

        AssertSameEntries(updated, VaultService.Open(path, Password));
        // The saved vault is still locked by the original password and by no other.
        Assert.ThrowsAny<CryptographicException>(() => VaultService.Open(path, WrongPassword));
    }

    [Fact]
    public void Dispose_ZeroesKeysAndPreventsAccess()
    {
        string path = CreateVault([SampleEntry("a")]);
        VaultSession session = VaultSession.Open(path, Password);
        byte[] kek = Key(session, "_kek");
        byte[] payloadKey = Key(session, "_payloadKey");
        // The keys are real before Dispose, so the zero check below is not vacuous.
        Assert.NotEqual(new byte[32], kek);
        Assert.NotEqual(new byte[32], payloadKey);

        session.Dispose();

        Assert.Equal(new byte[32], kek);
        Assert.Equal(new byte[32], payloadKey);
        Assert.Throws<ObjectDisposedException>(() => session.Entries);
        Assert.Throws<ObjectDisposedException>(() => session.Save([SampleEntry("b")]));
    }

    [Fact]
    public void Dispose_IsIdempotent()
    {
        string path = CreateVault([]);
        VaultSession session = VaultSession.Open(path, Password);

        session.Dispose();
        session.Dispose();
    }

    [Fact]
    public void Open_SameAsVaultServiceOpen_ReturnsSameEntries()
    {
        string path = CreateVault([SampleEntry("one"), SampleEntry("two")]);

        using VaultSession session = VaultSession.Open(path, Password);

        AssertSameEntries(VaultService.Open(path, Password), session.Entries);
    }

    [Fact]
    public void Save_SameAsVaultServiceSave_ProducesReadableVault()
    {
        string path = CreateVault([]);
        VaultEntry[] entries = [SampleEntry("saved")];

        using (VaultSession session = VaultSession.Open(path, Password))
        {
            session.Save(entries);
        }

        AssertSameEntries(entries, VaultService.Open(path, Password));
    }

    [Fact]
    public void Open_WrongPassword_ThrowsCryptographicException()
    {
        string path = CreateVault([SampleEntry("a")]);

        Assert.ThrowsAny<CryptographicException>(() => VaultSession.Open(path, WrongPassword));
    }

    [Fact]
    public void Open_MissingFile_ThrowsFileNotFoundException()
    {
        Assert.Throws<FileNotFoundException>(() => VaultSession.Open(Path.Combine(_directory, "missing.kvault"), Password));
    }

    [Fact]
    public void Open_KdfParamsOutsideBounds_ThrowsVaultFormatException()
    {
        string path = Path.Combine(_directory, "forged.kvault");
        VaultHeader header = VaultHeader.CreateNew("argon2id-v1", new byte[16], 8, 3, 4, "aes-256-gcm", "none", new byte[12]);
        File.WriteAllBytes(path, [.. header.Serialize(), .. new byte[20]]);

        VaultFormatException ex = Assert.Throws<VaultFormatException>(() => VaultSession.Open(path, Password));

        Assert.Contains("kdf_m_cost", ex.Message);
    }

    [Fact]
    public void Open_UnknownKdfProfile_ThrowsVaultFormatException()
    {
        string path = WriteForgedVault("scrypt-v1", "aes-256-gcm");

        VaultFormatException ex = Assert.Throws<VaultFormatException>(() => VaultSession.Open(path, Password));

        Assert.Contains("kdf_profile", ex.Message);
        Assert.Contains("scrypt-v1", ex.Message);
    }

    [Fact]
    public void Open_UnknownCipherProfile_ThrowsVaultFormatException()
    {
        string path = WriteForgedVault("argon2id-v1", "aes-128-cbc");

        VaultFormatException ex = Assert.Throws<VaultFormatException>(() => VaultSession.Open(path, Password));

        Assert.Contains("cipher_profile", ex.Message);
        Assert.Contains("aes-128-cbc", ex.Message);
    }

    [Fact]
    public void Entries_ReturnsCopy()
    {
        string path = CreateVault([SampleEntry("a")]);
        using VaultSession session = VaultSession.Open(path, Password);

        session.Entries[0].Title = "changed outside";

        Assert.Equal("Почта a", session.Entries[0].Title);
    }

    [Fact]
    public void Save_CopiesTheGivenEntries()
    {
        string path = CreateVault([]);
        using VaultSession session = VaultSession.Open(path, Password);
        VaultEntry entry = SampleEntry("a");

        session.Save([entry]);
        entry.Title = "changed after save";

        Assert.Equal("Почта a", session.Entries[0].Title);
    }

    [Fact]
    public void Save_UsesNewNonceEachTime_AndKeepsSalt()
    {
        string path = CreateVault([]);
        VaultHeader created = ReadHeader(path);
        using VaultSession session = VaultSession.Open(path, Password);

        session.Save([SampleEntry("a")]);
        VaultHeader first = ReadHeader(path);
        session.Save([SampleEntry("a")]);
        VaultHeader second = ReadHeader(path);

        Assert.NotEqual(created.PayloadNonce, first.PayloadNonce);
        Assert.NotEqual(first.PayloadNonce, second.PayloadNonce);
        Assert.Equal(created.KdfSalt, second.KdfSalt);
        Assert.Equal(created.KdfMCost, second.KdfMCost);
    }

    [Fact]
    public void Save_Failure_KeepsSessionUsable_AndDisposeStillZeroesKeys()
    {
        string subdirectory = Path.Combine(_directory, "sub");
        Directory.CreateDirectory(subdirectory);
        string path = Path.Combine(subdirectory, "vault.kvault");
        VaultService.Create(path, Password);
        VaultEntry[] original = [SampleEntry("original")];
        VaultService.Save(path, original, Password);

        VaultSession session = VaultSession.Open(path, Password);
        byte[] kek = Key(session, "_kek");
        byte[] payloadKey = Key(session, "_payloadKey");
        Directory.Delete(subdirectory, recursive: true);

        Assert.ThrowsAny<IOException>(() => session.Save([SampleEntry("lost")]));

        AssertSameEntries(original, session.Entries);
        session.Dispose();
        Assert.Equal(new byte[32], kek);
        Assert.Equal(new byte[32], payloadKey);
    }

    private string CreateVault(IReadOnlyList<VaultEntry> entries)
    {
        string path = Path.Combine(_directory, Guid.NewGuid().ToString("N") + ".kvault");
        VaultService.Create(path, Password);
        if (entries.Count > 0)
        {
            VaultService.Save(path, entries, Password);
        }

        return path;
    }

    // A structurally valid header with in-bounds KDF parameters and the given profile names, followed by a dummy payload.
    private string WriteForgedVault(string kdfProfile, string cipherProfile)
    {
        string path = Path.Combine(_directory, Guid.NewGuid().ToString("N") + ".kvault");
        VaultHeader header = VaultHeader.CreateNew(kdfProfile, new byte[16], 16, 1, 1, cipherProfile, "none", new byte[12]);
        File.WriteAllBytes(path, [.. header.Serialize(), .. new byte[20]]);
        return path;
    }

    // The session's keys are private; the test needs the live arrays to see that Dispose zeroes them.
    private static byte[] Key(VaultSession session, string field) =>
        (byte[])typeof(VaultSession).GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(session)!;

    private static VaultHeader ReadHeader(string path) => VaultHeader.ReadFrom(File.ReadAllBytes(path));

    private static VaultEntry SampleEntry(string name) => new()
    {
        Id = Guid.NewGuid().ToString(),
        Title = "Почта " + name,
        Username = name + "@example.com",
        Password = "p\"a\\ss/" + name,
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
}
