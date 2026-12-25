namespace SecureVault.Core.Enums;

/// <summary>What an API token may do, on top of its owner's own permissions.</summary>
public enum ApiTokenScope
{
    /// <summary>Read folders and secrets, including secret values.</summary>
    Read = 0,

    /// <summary>Also create, change, delete and restore secrets.</summary>
    ReadWrite = 1,

    /// <summary>Everything the owner can do. Only for Super Admins.</summary>
    Admin = 2
}
