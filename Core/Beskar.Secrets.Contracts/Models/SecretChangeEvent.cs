using Beskar.Secrets.Contracts.Enums;

namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Non-sensitive change notification emitted whenever a secret mutates inside a local or cluster-synced vault.
/// </summary>
/// <param name="Timestamp">UTC timestamp of the mutation.</param>
/// <param name="Kind">Mutation kind.</param>
/// <param name="SecretName">Logical secret name.</param>
/// <param name="Version">Affected secret version (or 0 when all versions were destroyed).</param>
public readonly record struct SecretChangeEvent(
   DateTimeOffset Timestamp,
   SecretChangeKind Kind,
   string SecretName,
   uint Version);
