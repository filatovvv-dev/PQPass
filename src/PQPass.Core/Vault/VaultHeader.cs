using System.Buffers.Binary;
using System.Text;

namespace PQPass.Core.Vault;

/// <summary>
/// The unencrypted header of a .kvault v1 file, including the extension block (ToR 6.2).
/// All integers are little-endian; strings are UTF-8 prefixed with a uint16 byte length.
/// </summary>
/// <remarks>
/// Instances are created only by <see cref="ReadFrom(ReadOnlySpan{byte})"/> and
/// <see cref="ReadFrom(Stream)"/>. Profile values are not validated here.
/// </remarks>
public sealed class VaultHeader
{
    /// <summary>The only format version supported by this class.</summary>
    public const uint CurrentFormatVersion = 1;

    private const int SaltSize = 16;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int StreamChunkSize = 4096;

    private static readonly byte[] MagicBytes = new byte[] { 0x50, 0x51, 0x50, 0x41, 0x53, 0x53, 0x00, 0x00 };

    // Rejects invalid UTF-8 instead of replacing it, so that a parsed header serializes back byte for byte.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private VaultHeader()
    {
    }

    /// <summary>Gets the file signature, <c>PQPASS\0\0</c>.</summary>
    public byte[] Magic { get; private init; } = [];

    /// <summary>Gets the format version.</summary>
    public uint FormatVersion { get; private init; }

    /// <summary>Gets the key derivation profile name.</summary>
    public string KdfProfile { get; private init; } = "";

    /// <summary>Gets the 16-byte key derivation salt.</summary>
    public byte[] KdfSalt { get; private init; } = [];

    /// <summary>Gets the key derivation memory cost in KiB.</summary>
    public uint KdfMCost { get; private init; }

    /// <summary>Gets the key derivation iteration count.</summary>
    public uint KdfTCost { get; private init; }

    /// <summary>Gets the key derivation degree of parallelism.</summary>
    public uint KdfPCost { get; private init; }

    /// <summary>Gets the payload cipher profile name.</summary>
    public string CipherProfile { get; private init; } = "";

    /// <summary>Gets the post-quantum extension name.</summary>
    public string PqcExtension { get; private init; } = "";

    /// <summary>Gets the 12-byte payload nonce.</summary>
    public byte[] PayloadNonce { get; private init; } = [];

    /// <summary>Gets the 16-byte payload authentication tag.</summary>
    public byte[] PayloadTag { get; private init; } = [];

    /// <summary>Gets the extension block data; empty in v1.0.</summary>
    public byte[] ExtensionData { get; private init; } = [];

    /// <summary>Gets the exact number of bytes produced by <see cref="Serialize"/>.</summary>
    /// <returns>The serialized size in bytes.</returns>
    /// <exception cref="VaultFormatException">A string field cannot be serialized.</exception>
    public int GetSerializedSize() => checked(
        MagicBytes.Length
        + sizeof(uint)
        + sizeof(ushort) + GetStringSize(KdfProfile)
        + SaltSize
        + (3 * sizeof(uint))
        + sizeof(ushort) + GetStringSize(CipherProfile)
        + sizeof(ushort) + GetStringSize(PqcExtension)
        + NonceSize
        + TagSize
        + sizeof(uint) + ExtensionData.Length);

    /// <summary>Serializes the header into a new array.</summary>
    /// <returns>The serialized header.</returns>
    /// <exception cref="VaultFormatException">A string field cannot be serialized.</exception>
    public byte[] Serialize()
    {
        byte[] result = new byte[GetSerializedSize()];
        WriteTo(result);
        return result;
    }

    /// <summary>Writes the header to the start of <paramref name="destination"/>.</summary>
    /// <param name="destination">A buffer of at least <see cref="GetSerializedSize"/> bytes.</param>
    /// <exception cref="ArgumentException">The destination is too small.</exception>
    /// <exception cref="VaultFormatException">A string field cannot be serialized.</exception>
    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < GetSerializedSize())
        {
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));
        }

        Span<byte> rest = destination;
        WriteBytes(ref rest, MagicBytes);
        WriteUInt32(ref rest, FormatVersion);
        WriteString(ref rest, KdfProfile);
        WriteBytes(ref rest, KdfSalt);
        WriteUInt32(ref rest, KdfMCost);
        WriteUInt32(ref rest, KdfTCost);
        WriteUInt32(ref rest, KdfPCost);
        WriteString(ref rest, CipherProfile);
        WriteString(ref rest, PqcExtension);
        WriteBytes(ref rest, PayloadNonce);
        WriteBytes(ref rest, PayloadTag);
        WriteUInt32(ref rest, (uint)ExtensionData.Length);
        WriteBytes(ref rest, ExtensionData);
    }

    /// <summary>
    /// Reads a header from the start of <paramref name="source"/>. Bytes after the header are ignored;
    /// <see cref="GetSerializedSize"/> of the result gives the number of bytes consumed.
    /// </summary>
    /// <param name="source">The buffer that starts with a header.</param>
    /// <returns>The parsed header.</returns>
    /// <exception cref="VaultFormatException">The data is not a valid v1 header.</exception>
    public static VaultHeader ReadFrom(ReadOnlySpan<byte> source) =>
        TryParse(source, out VaultHeader? header, out _, out string error)
            ? header!
            : throw new VaultFormatException(error);

    /// <summary>
    /// Reads a header from the current position of <paramref name="stream"/> and leaves the stream
    /// at the first byte after the header.
    /// </summary>
    /// <param name="stream">A readable stream; it does not need to be seekable.</param>
    /// <returns>The parsed header.</returns>
    /// <exception cref="VaultFormatException">The data is not a valid v1 header.</exception>
    public static VaultHeader ReadFrom(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);

        using var buffer = new MemoryStream();
        byte[] chunk = new byte[StreamChunkSize];

        while (true)
        {
            ReadOnlySpan<byte> data = buffer.GetBuffer().AsSpan(0, (int)buffer.Length);
            if (TryParse(data, out VaultHeader? header, out int required, out string error))
            {
                return header!;
            }

            // required == 0 means the data is invalid, not merely incomplete.
            if (required == 0)
            {
                throw new VaultFormatException(error);
            }

            // Never read past the field being parsed. The buffer grows only with data that
            // actually arrives, so a forged length cannot force a large allocation.
            int read = stream.Read(chunk, 0, Math.Min(chunk.Length, required - data.Length));
            if (read == 0)
            {
                throw new VaultFormatException(error);
            }

            buffer.Write(chunk, 0, read);
        }
    }

    // The single definition of the read layout. On failure, a non-zero "required" is the
    // total number of bytes needed to make further progress.
    private static bool TryParse(ReadOnlySpan<byte> source, out VaultHeader? header, out int required, out string error)
    {
        header = null;
        var reader = new Reader(source);

        if (!reader.TryRead(MagicBytes.Length, out ReadOnlySpan<byte> magic))
        {
            return Incomplete(reader, out required, out error);
        }

        if (!magic.SequenceEqual(MagicBytes))
        {
            return Invalid("Invalid magic bytes", out required, out error);
        }

        if (!reader.TryReadUInt32(out uint version))
        {
            return Incomplete(reader, out required, out error);
        }

        if (version != CurrentFormatVersion)
        {
            return Invalid($"Unsupported format version: {version}", out required, out error);
        }

        if (!reader.TryReadString(out ReadOnlySpan<byte> kdfProfile)
            || !reader.TryRead(SaltSize, out ReadOnlySpan<byte> salt)
            || !reader.TryReadUInt32(out uint mCost)
            || !reader.TryReadUInt32(out uint tCost)
            || !reader.TryReadUInt32(out uint pCost)
            || !reader.TryReadString(out ReadOnlySpan<byte> cipherProfile)
            || !reader.TryReadString(out ReadOnlySpan<byte> pqcExtension)
            || !reader.TryRead(NonceSize, out ReadOnlySpan<byte> nonce)
            || !reader.TryRead(TagSize, out ReadOnlySpan<byte> tag)
            || !reader.TryReadUInt32(out uint extensionLength))
        {
            return Incomplete(reader, out required, out error);
        }

        // The whole header has to fit into a single array.
        if (extensionLength > (uint)(Array.MaxLength - reader.Position))
        {
            return Invalid("Extension length exceeds the available data", out required, out error);
        }

        if (!reader.TryRead((int)extensionLength, out ReadOnlySpan<byte> extension))
        {
            required = reader.Required;
            error = "Extension length exceeds the available data";
            return false;
        }

        string kdfProfileText;
        string cipherProfileText;
        string pqcExtensionText;
        try
        {
            kdfProfileText = StrictUtf8.GetString(kdfProfile);
            cipherProfileText = StrictUtf8.GetString(cipherProfile);
            pqcExtensionText = StrictUtf8.GetString(pqcExtension);
        }
        catch (DecoderFallbackException)
        {
            return Invalid("Header string is not valid UTF-8", out required, out error);
        }

        header = new VaultHeader
        {
            Magic = magic.ToArray(),
            FormatVersion = version,
            KdfProfile = kdfProfileText,
            KdfSalt = salt.ToArray(),
            KdfMCost = mCost,
            KdfTCost = tCost,
            KdfPCost = pCost,
            CipherProfile = cipherProfileText,
            PqcExtension = pqcExtensionText,
            PayloadNonce = nonce.ToArray(),
            PayloadTag = tag.ToArray(),
            ExtensionData = extension.ToArray(),
        };
        required = 0;
        error = "";
        return true;
    }

    private static bool Incomplete(in Reader reader, out int required, out string error)
    {
        required = reader.Required;
        error = "Truncated header";
        return false;
    }

    private static bool Invalid(string message, out int required, out string error)
    {
        required = 0;
        error = message;
        return false;
    }

    private static int GetStringSize(string value)
    {
        int size = StrictUtf8.GetByteCount(value);
        return size <= ushort.MaxValue
            ? size
            : throw new VaultFormatException("Header string is longer than 65535 bytes");
    }

    private static void WriteBytes(ref Span<byte> destination, ReadOnlySpan<byte> value)
    {
        value.CopyTo(destination);
        destination = destination[value.Length..];
    }

    private static void WriteUInt32(ref Span<byte> destination, uint value)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(destination, value);
        destination = destination[sizeof(uint)..];
    }

    private static void WriteString(ref Span<byte> destination, string value)
    {
        int size = GetStringSize(value);
        BinaryPrimitives.WriteUInt16LittleEndian(destination, (ushort)size);
        destination = destination[sizeof(ushort)..];
        StrictUtf8.GetBytes(value, destination);
        destination = destination[size..];
    }

    private ref struct Reader(ReadOnlySpan<byte> source)
    {
        private readonly ReadOnlySpan<byte> _source = source;

        public int Position { get; private set; }

        public int Required { get; private set; }

        public bool TryRead(int count, out ReadOnlySpan<byte> value)
        {
            if (count > _source.Length - Position)
            {
                Required = Position + count;
                value = default;
                return false;
            }

            value = _source.Slice(Position, count);
            Position += count;
            return true;
        }

        public bool TryReadUInt32(out uint value)
        {
            bool success = TryRead(sizeof(uint), out ReadOnlySpan<byte> bytes);
            value = success ? BinaryPrimitives.ReadUInt32LittleEndian(bytes) : 0;
            return success;
        }

        public bool TryReadString(out ReadOnlySpan<byte> value)
        {
            value = default;
            return TryRead(sizeof(ushort), out ReadOnlySpan<byte> length)
                && TryRead(BinaryPrimitives.ReadUInt16LittleEndian(length), out value);
        }
    }
}
