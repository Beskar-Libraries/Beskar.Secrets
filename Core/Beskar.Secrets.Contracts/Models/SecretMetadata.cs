namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Non-sensitive metadata describing a stored secret version.
/// </summary>
/// <param name="Name">Logical secret name.</param>
/// <param name="Version">Monotonically increasing 1-based secret version.</param>
/// <param name="CreatedAt">UTC timestamp when this version was stored.</param>
/// <param name="ExpiresAt">Optional UTC expiration timestamp.</param>
/// <param name="IsDeleted">Indicates whether this secret is currently soft-deleted (recoverable via undelete).</param>
/// <param name="IsDestroyed">Indicates whether this version's bytes have been permanently zeroed and shredded.</param>
/// <param name="Tags">Optional non-sensitive metadata tags attached to this version.</param>
public readonly record struct SecretMetadata(
   string Name,
   uint Version,
   DateTimeOffset CreatedAt,
   DateTimeOffset? ExpiresAt,
   bool IsDeleted,
   bool IsDestroyed = false,
   IReadOnlyDictionary<string, string>? Tags = null);
