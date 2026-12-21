namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Non-sensitive progress snapshot returned while submitting Shamir threshold shares to unseal a vault.
/// </summary>
/// <param name="SubmittedShares">Number of unique valid shares currently staged in memory.</param>
/// <param name="Threshold">Total shares required to complete unsealing.</param>
/// <param name="IsUnsealed"><see langword="true"/> once the vault has successfully reconstructed its key and unsealed.</param>
public readonly record struct UnsealProgress(
   int SubmittedShares,
   int Threshold,
   bool IsUnsealed);
