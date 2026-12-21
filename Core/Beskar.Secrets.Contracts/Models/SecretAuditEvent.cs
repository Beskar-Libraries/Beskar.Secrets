using Beskar.Secrets.Contracts.Enums;

namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Structured, secret-free audit record emitted whenever a key or secret is accessed or mutated.
/// </summary>
/// <param name="Timestamp">UTC timestamp when the operation occurred.</param>
/// <param name="Action">The operation category.</param>
/// <param name="Target">Logical secret name, key name, or vault identifier.</param>
/// <param name="Version">Associated key or secret version, when applicable.</param>
/// <param name="Succeeded">Whether the operation succeeded.</param>
/// <param name="ErrorCode">Error code if the operation failed.</param>
public readonly record struct SecretAuditEvent(
   DateTimeOffset Timestamp,
   SecretAuditAction Action,
   string Target,
   uint Version,
   bool Succeeded,
   SecretErrorCode ErrorCode = SecretErrorCode.None);
