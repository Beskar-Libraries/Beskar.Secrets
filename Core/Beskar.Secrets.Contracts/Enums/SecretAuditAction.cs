using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Contracts.Enums;

/// <summary>
/// Auditable lifecycle and access operations emitted by vaults, key rings, and protectors.
/// </summary>
[FastEnum]
public enum SecretAuditAction : byte
{
   /// <summary>A secret value was read.</summary>
   SecretRead = 1,

   /// <summary>A secret value was created or updated.</summary>
   SecretWritten = 2,

   /// <summary>A secret value was soft-deleted.</summary>
   SecretDeleted = 3,

   /// <summary>A new key family was created.</summary>
   KeyCreated = 4,

   /// <summary>A key family was rotated to a new active version.</summary>
   KeyRotated = 5,

   /// <summary>A key version was permanently revoked.</summary>
   KeyRevoked = 6,

   /// <summary>A sealed vault was unsealed.</summary>
   VaultUnsealed = 7,

   /// <summary>A vault was sealed and in-memory key material zeroed.</summary>
   VaultSealed = 8,

   /// <summary>A vault's master unseal credential or VMK was rotated.</summary>
   VaultMasterKeyRotated = 9,

   /// <summary>A payload was encrypted into an envelope.</summary>
   EnvelopeEncrypted = 10,

   /// <summary>An envelope payload was decrypted.</summary>
   EnvelopeDecrypted = 11,

   /// <summary>An envelope DEK was re-wrapped under a newer key version.</summary>
   EnvelopeRewrapped = 12,

   /// <summary>An operation was denied by access control or failed authentication.</summary>
   AccessDenied = 13,

   /// <summary>A soft-deleted secret was restored.</summary>
   SecretUndeleted = 14,

   /// <summary>One or more secret versions were permanently destroyed and zeroed.</summary>
   SecretDestroyed = 15,

   /// <summary>A cluster sealing key epoch was rotated or retired.</summary>
   ClusterKeyRotated = 16,

   /// <summary>A synced cluster log was compacted into a fresh encrypted snapshot.</summary>
   VaultCompacted = 17,

   /// <summary>A potentially destructive operation was blocked by a built-in safety guard.</summary>
   OperationGuarded = 18,

   /// <summary>A vault unseal attempt failed due to invalid credentials, rollback detection, or lockout.</summary>
   UnsealFailed = 19
}
