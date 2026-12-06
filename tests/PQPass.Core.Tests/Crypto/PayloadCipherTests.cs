using System.Security.Cryptography;
using PQPass.Core.Crypto;
using Xunit;

namespace PQPass.Core.Tests.Crypto;

public class PayloadCipherTests
{
    // Fixed non-secret test values.
    private static readonly byte[] Key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    private static readonly byte[] Nonce = Enumerable.Range(1, 12).Select(i => (byte)i).ToArray();
    private static readonly byte[] Aad = [0x0A, 0x0B, 0x0C];
    private static readonly PayloadCipher Cipher = new();

    [Fact]
    public void EncryptDecrypt_100Bytes_RoundTrips()
    {
        byte[] plaintext = Enumerable.Range(0, 100).Select(i => (byte)(i * 7)).ToArray();

        (byte[] ciphertext, byte[] tag) = Cipher.Encrypt(plaintext, Key, Nonce, Aad);
        byte[] decrypted = Cipher.Decrypt(ciphertext, tag, Key, Nonce, Aad);

        Assert.Equal(plaintext.Length, ciphertext.Length);
        Assert.Equal(16, tag.Length);
        Assert.NotEqual(plaintext, ciphertext);
        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void EncryptDecrypt_EmptyPlaintext_RoundTrips()
    {
        (byte[] ciphertext, byte[] tag) = Cipher.Encrypt([], Key, Nonce, Aad);
        byte[] decrypted = Cipher.Decrypt(ciphertext, tag, Key, Nonce, Aad);

        Assert.Empty(ciphertext);
        Assert.Empty(decrypted);
    }

    [Fact]
    public void Decrypt_DifferentAad_Throws()
    {
        (byte[] ciphertext, byte[] tag) = Cipher.Encrypt([1, 2, 3], Key, Nonce, [0xAA]);

        Assert.ThrowsAny<CryptographicException>(() => Cipher.Decrypt(ciphertext, tag, Key, Nonce, [0xBB]));
    }

    [Fact]
    public void Decrypt_ModifiedTag_Throws()
    {
        (byte[] ciphertext, byte[] tag) = Cipher.Encrypt([1, 2, 3], Key, Nonce, Aad);
        tag[0] ^= 0x01;

        Assert.ThrowsAny<CryptographicException>(() => Cipher.Decrypt(ciphertext, tag, Key, Nonce, Aad));
    }

    [Fact]
    public void Decrypt_ModifiedCiphertext_Throws()
    {
        (byte[] ciphertext, byte[] tag) = Cipher.Encrypt([1, 2, 3], Key, Nonce, Aad);
        ciphertext[0] ^= 0x01;

        Assert.ThrowsAny<CryptographicException>(() => Cipher.Decrypt(ciphertext, tag, Key, Nonce, Aad));
    }

    [Fact]
    public void Decrypt_WrongKey_Throws()
    {
        (byte[] ciphertext, byte[] tag) = Cipher.Encrypt([1, 2, 3], Key, Nonce, Aad);
        byte[] otherKey = new byte[32];

        Assert.ThrowsAny<CryptographicException>(() => Cipher.Decrypt(ciphertext, tag, otherKey, Nonce, Aad));
    }

    [Fact]
    public void Encrypt_DifferentNonces_GiveDifferentCiphertext()
    {
        byte[] plaintext = new byte[32];
        byte[] otherNonce = new byte[12];

        (byte[] first, _) = Cipher.Encrypt(plaintext, Key, Nonce, Aad);
        (byte[] second, _) = Cipher.Encrypt(plaintext, Key, otherNonce, Aad);

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void Encrypt_WrongKeyLength_Throws()
    {
        Assert.Throws<ArgumentException>(() => Cipher.Encrypt([1], new byte[31], Nonce, Aad));
        Assert.Throws<ArgumentException>(() => Cipher.Encrypt([1], new byte[33], Nonce, Aad));
    }

    [Fact]
    public void Encrypt_WrongNonceLength_Throws()
    {
        Assert.Throws<ArgumentException>(() => Cipher.Encrypt([1], Key, new byte[11], Aad));
        Assert.Throws<ArgumentException>(() => Cipher.Encrypt([1], Key, new byte[13], Aad));
    }

    [Fact]
    public void Decrypt_WrongLengths_Throw()
    {
        (byte[] ciphertext, byte[] tag) = Cipher.Encrypt([1, 2, 3], Key, Nonce, Aad);

        Assert.Throws<ArgumentException>(() => Cipher.Decrypt(ciphertext, tag, new byte[31], Nonce, Aad));
        Assert.Throws<ArgumentException>(() => Cipher.Decrypt(ciphertext, tag, Key, new byte[11], Aad));
        Assert.Throws<ArgumentException>(() => Cipher.Decrypt(ciphertext, new byte[15], Key, Nonce, Aad));
        Assert.Throws<ArgumentException>(() => Cipher.Decrypt(ciphertext, new byte[17], Key, Nonce, Aad));
    }
}
