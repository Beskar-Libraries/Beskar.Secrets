using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Synced.Enums;

/// <summary>
/// Deterministic mutation kind stored in the encrypted backing store log.
/// </summary>
[FastEnum]
public enum SyncedMutationKind : byte
{
   /// <summary>Stores a new secret version.</summary>
   PutSecret = 1,

   /// <summary>Soft-deletes a secret.</summary>
   DeleteSecret = 2,

   /// <summary>Restores a soft-deleted secret.</summary>
   UndeleteSecret = 3,

   /// <summary>Permanently destroys and zeroes one or all versions of a secret.</summary>
   DestroySecret = 4,

   /// <summary>Creates version 1 of a cryptographic key family.</summary>
   CreateKey = 5,

   /// <summary>Rotates a cryptographic key family to the next version.</summary>
   RotateKey = 6,

   /// <summary>Permanently revokes a specific key version.</summary>
   RevokeKey = 7
}
