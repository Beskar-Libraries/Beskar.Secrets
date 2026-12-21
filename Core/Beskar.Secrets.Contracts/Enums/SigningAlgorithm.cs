using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Contracts.Enums;

/// <summary>
/// Supported elliptic-curve asymmetric signature algorithms.
/// </summary>
[FastEnum]
public enum SigningAlgorithm : byte
{
   /// <summary>ECDSA over NIST P-256 with SHA-256 (ES256).</summary>
   EcdsaP256Sha256 = 1,

   /// <summary>ECDSA over NIST P-384 with SHA-384 (ES384).</summary>
   EcdsaP384Sha384 = 2
}
