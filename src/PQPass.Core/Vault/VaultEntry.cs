namespace PQPass.Core.Vault;

/// <summary>A single record of the vault (ToR 6.3). The members are serialized as camelCase JSON.</summary>
/// <remarks>
/// <see cref="Password"/> and <see cref="Notes"/> are secrets. This type deliberately has no
/// <c>ToString</c> override and is not a record, so a secret cannot end up in a log by accident.
/// </remarks>
public sealed class VaultEntry
{
    /// <summary>Gets or sets the entry identifier, a GUID as a string.</summary>
    public string Id { get; set; } = "";

    /// <summary>Gets or sets the display title.</summary>
    public string Title { get; set; } = "";

    /// <summary>Gets or sets the user name.</summary>
    public string Username { get; set; } = "";

    /// <summary>Gets or sets the password.</summary>
    public string Password { get; set; } = "";

    /// <summary>Gets or sets the web address.</summary>
    public string Url { get; set; } = "";

    /// <summary>Gets or sets the free-form notes.</summary>
    public string Notes { get; set; } = "";
}
