using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Contracts.Enums;

/// <summary>
/// Defines the cryptographic purpose bound to a key family.
/// </summary>
[FastEnum]
public enum KeyPurpose : byte
{
   /// <summary>Key-encryption key used to wrap data-encryption keys in envelopes and streams.</summary>
   EnvelopeEncryption = 1,

   /// <summary>Symmetric key used for HMAC signing and verification.</summary>
   SymmetricSigning = 2,

   /// <summary>Root key used for HKDF subkey derivation.</summary>
   KeyDerivation = 3,

   /// <summary>Master key used to seal and unseal persistent vaults or cluster backing logs.</summary>
   VaultSealing = 4
}
