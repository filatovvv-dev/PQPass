namespace PQPass.Core.Vault;

/// <summary>The exception thrown when data does not conform to the .kvault format.</summary>
public sealed class VaultFormatException : Exception
{
    /// <summary>Initializes a new instance with a message describing the format error.</summary>
    /// <param name="message">The error message. It must not contain secrets.</param>
    public VaultFormatException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance with a message and the underlying cause.</summary>
    /// <param name="message">The error message. It must not contain secrets.</param>
    /// <param name="inner">The exception that caused this error.</param>
    public VaultFormatException(string message, Exception inner)
        : base(message, inner)
    {
    }
}
