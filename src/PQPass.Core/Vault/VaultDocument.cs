namespace PQPass.Core.Vault;

/// <summary>The root of the decrypted payload: <c>{"entries": [...]}</c> (ToR 6.3).</summary>
public sealed class VaultDocument
{
    /// <summary>Gets or sets the vault entries.</summary>
    public List<VaultEntry> Entries { get; set; } = new();
}
