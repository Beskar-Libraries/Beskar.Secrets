using Beskar.Secrets.Contracts.Enums;

namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Non-sensitive metadata describing a specific version of a named key inside a key ring.
/// </summary>
/// <param name="KeyName">Logical key family name.</param>
/// <param name="Version">Monotonically increasing 1-based version number.</param>
/// <param name="Algorithm">AEAD cipher algorithm bound to this key version.</param>
/// <param name="Purpose">Cryptographic purpose bound to this key version.</param>
/// <param name="State">Lifecycle state of this key version.</param>
/// <param name="CreatedAt">UTC timestamp when this key version was created.</param>
/// <param name="ExpiresAt">Optional UTC expiration timestamp.</param>
public readonly record struct KeyVersionInfo(
   string KeyName,
   uint Version,
   CipherAlgorithm Algorithm,
   KeyPurpose Purpose,
   KeyVersionState State,
   DateTimeOffset CreatedAt,
   DateTimeOffset? ExpiresAt);
