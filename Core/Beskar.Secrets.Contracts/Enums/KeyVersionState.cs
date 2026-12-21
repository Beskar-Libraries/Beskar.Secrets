using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Contracts.Enums;

/// <summary>
/// Lifecycle state of an individual key version inside a key ring.
/// </summary>
[FastEnum]
public enum KeyVersionState : byte
{
   /// <summary>Primary active version used for new encryption and signing operations.</summary>
   Active = 1,

   /// <summary>Retired version permitted only for decryption, verification, or re-wrapping.</summary>
   DecryptOnly = 2,

   /// <summary>Revoked version rejected for all cryptographic operations.</summary>
   Revoked = 3
}
