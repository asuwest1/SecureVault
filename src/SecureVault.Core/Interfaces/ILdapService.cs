namespace SecureVault.Core.Interfaces;

/// <summary>
/// Reads Active Directory over LDAPS. Every method throws <see cref="DirectoryUnavailableException"/>
/// if the directory cannot answer, so an outage is never mistaken for "no such user".
/// </summary>
public interface ILdapService
{
    /// <summary>Checks a password. Returns null for an unknown or disabled user or a wrong password.</summary>
    Task<DirectoryUser?> AuthenticateAsync(string username, string password, CancellationToken cancellationToken = default);

    /// <summary>Looks a user up without their password. Returns null if deleted, disabled or expired.</summary>
    Task<DirectoryUser?> FindAsync(Guid directoryId, CancellationToken cancellationToken = default);

    Task<bool> GroupExistsAsync(string groupName, CancellationToken cancellationToken = default);
}

/// <param name="Id">The account's objectGUID. Unlike the username, it is never reused.</param>
/// <param name="Groups">Names of all groups the user is in, including through nested groups.</param>
public record DirectoryUser(Guid Id, string Username, string? Email, IReadOnlyList<string> Groups);

public class DirectoryUnavailableException(Exception inner) : Exception("The directory is unavailable.", inner);
