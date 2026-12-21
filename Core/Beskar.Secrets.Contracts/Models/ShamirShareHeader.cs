namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Non-sensitive metadata parsed from a Shamir secret share.
/// </summary>
/// <param name="Index">1-based unique x-coordinate of this share.</param>
/// <param name="Threshold">Minimum distinct shares required to reconstruct the secret.</param>
/// <param name="TotalShares">Total shares created in the original split.</param>
/// <param name="SecretLength">Byte length of the protected secret.</param>
public readonly record struct ShamirShareHeader(
   byte Index,
   byte Threshold,
   byte TotalShares,
   int SecretLength);
