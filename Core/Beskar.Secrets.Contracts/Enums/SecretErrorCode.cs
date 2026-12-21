using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Contracts.Enums;

/// <summary>
/// Machine-readable error codes returned by <c>Beskar.Secrets</c> operations.
/// </summary>
[FastEnum]
public enum SecretErrorCode : byte
{
   /// <summary>No error occurred.</summary>
   None = 0,

   /// <summary>Requested secret was not found or has been deleted.</summary>
   NotFound = 1,

   /// <summary>Requested key family or key version does not exist.</summary>
   KeyNotFound = 2,

   /// <summary>Referenced key version has been revoked.</summary>
   KeyRevoked = 3,

   /// <summary>Referenced key version has expired.</summary>
   KeyExpired = 4,

   /// <summary>Key purpose does not match the requested cryptographic operation.</summary>
   InvalidPurpose = 5,

   /// <summary>AEAD tag or MAC verification failed due to tampering, wrong key, or AAD mismatch.</summary>
   AuthenticationFailed = 6,

   /// <summary>Envelope header or binary framing is malformed.</summary>
   InvalidEnvelope = 7,

   /// <summary>Cipher algorithm identifier is unknown or unsupported on this platform.</summary>
   UnsupportedAlgorithm = 8,

   /// <summary>Wire format version is not supported.</summary>
   UnsupportedVersion = 9,

   /// <summary>Vault is currently sealed or not started and refuses secret access.</summary>
   VaultSealed = 10,

   /// <summary>Unseal passphrase, master key, or KMS unwrap credential is invalid.</summary>
   InvalidUnsealKey = 11,

   /// <summary>Optimistic concurrency expected version did not match current version.</summary>
   VersionConflict = 12,

   /// <summary>Caller-provided destination buffer is too small.</summary>
   BufferTooSmall = 13,

   /// <summary>Secret has passed its configured expiration timestamp.</summary>
   SecretExpired = 14,

   /// <summary>Input argument failed validation.</summary>
   InvalidArgument = 15,

   /// <summary>Underlying stored data or stream frame is corrupted or truncated.</summary>
   CorruptedData = 16,

   /// <summary>Caller policy does not grant permission for the requested secret path or operation.</summary>
   AccessDenied = 17,

   /// <summary>Vault unseal attempts are temporarily locked out after repeated failures.</summary>
   VaultLockedOut = 18,

   /// <summary>Stored vault file generation is older than the last known committed generation.</summary>
   RollbackDetected = 19,

   /// <summary>Secret version has been permanently destroyed and cannot be recovered.</summary>
   SecretDestroyed = 20,

   /// <summary>Cluster sealing epoch is unknown or revoked.</summary>
   InvalidEpoch = 21,

   /// <summary>Underlying durable storage write failed; in-memory state was rolled back.</summary>
   StorageFailure = 22,

   /// <summary>Operation was blocked by a built-in safety guard to prevent accidental key or data loss.</summary>
   OperationGuarded = 23
}
