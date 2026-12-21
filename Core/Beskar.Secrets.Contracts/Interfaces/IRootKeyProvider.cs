using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Contracts.Interfaces;

/// <summary>
/// Abstraction for acquiring a 256-bit bootstrap root key (for example, from a systemd credential file,
/// Kubernetes tmpfs secret, environment variable, or external KMS/HSM auto-unseal adapter).
/// </summary>
public interface IRootKeyProvider
{
   /// <summary>Loads a 32-byte root sealing key into a redacted, disposable <see cref="SecretLease"/>.</summary>
   public ValueTask<Result<SecretLease, SecretError>> LoadRootKeyAsync(CancellationToken ct = default);
}
