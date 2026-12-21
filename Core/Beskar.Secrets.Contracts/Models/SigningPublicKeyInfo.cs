using Beskar.Secrets.Contracts.Enums;

namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Public metadata and SubjectPublicKeyInfo (SPKI) bytes for a versioned asymmetric signing key.
/// </summary>
/// <param name="KeyName">Logical signing key family name.</param>
/// <param name="Version">Monotonically increasing 1-based key version.</param>
/// <param name="Algorithm">Elliptic-curve signature algorithm bound to this version.</param>
/// <param name="State">Lifecycle state of this key version.</param>
/// <param name="CreatedAt">UTC timestamp when this key version was created.</param>
/// <param name="ExpiresAt">Optional UTC expiration timestamp.</param>
/// <param name="SubjectPublicKeyInfo">DER-encoded SubjectPublicKeyInfo public key bytes.</param>
public readonly record struct SigningPublicKeyInfo(
   string KeyName,
   uint Version,
   SigningAlgorithm Algorithm,
   KeyVersionState State,
   DateTimeOffset CreatedAt,
   DateTimeOffset? ExpiresAt,
   byte[] SubjectPublicKeyInfo);
