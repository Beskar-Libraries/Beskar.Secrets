using Beskar.Memory.Results;
using Beskar.Secrets.Access;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Vault;

/// <summary>
/// Convenience extensions for storing UTF-8 secrets, creating least-privilege scoped views,
/// and deriving versioned <see cref="IKeyRing"/> adapters on <see cref="ISecretVault"/>.
/// </summary>
public static class SecretVaultExtensions
{
   extension(ISecretVault vault)
   {
      /// <summary>Stores a UTF-8 string secret in the vault and immediately zeroes the temporary encoding buffer.</summary>
      public async ValueTask<Result<SecretMetadata, SecretError>> SetUtf8Async(
         string name,
         string value,
         SecretPutOptions options = default,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(vault);
         ArgumentNullException.ThrowIfNull(value);

         using var lease = SecretLease.FromUtf8(value);
         return await vault.SetAsync(name, lease.AsMemory(), options, ct).ConfigureAwait(false);
      }

      /// <summary>Stores a <see cref="SecretLease"/> value in the vault.</summary>
      public ValueTask<Result<SecretMetadata, SecretError>> SetLeaseAsync(
         string name,
         SecretLease lease,
         SecretPutOptions options = default,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(vault);
         ArgumentNullException.ThrowIfNull(lease);

         return vault.SetAsync(name, lease.AsMemory(), options, ct);
      }

      /// <summary>Creates a least-privilege <see cref="ScopedSecretVault"/> enforcing the specified <paramref name="rules"/>.</summary>
      public ScopedSecretVault CreateScoped(
         string principalName,
         IEnumerable<SecretPolicyRule> rules,
         TimeProvider? timeProvider = null,
         ISecretAuditSink? auditSink = null)
      {
         ArgumentNullException.ThrowIfNull(vault);

         var policy = new SecretAccessPolicy(principalName, rules);
         return new ScopedSecretVault(vault, policy, timeProvider, auditSink);
      }

      /// <summary>
      /// Wraps this vault in a <see cref="VaultSecretKeyRing"/> so versioned vault secrets can be used directly
      /// with <see cref="Crypto.EnvelopeProtector"/>, <see cref="Crypto.ChunkedStreamProtector"/>, and <see cref="Crypto.MacProtector"/>.
      /// </summary>
      public VaultSecretKeyRing AsKeyRing(
         CipherAlgorithm algorithm = CipherAlgorithm.Aes256Gcm,
         KeyPurpose purpose = KeyPurpose.EnvelopeEncryption,
         ReadOnlySpan<byte> domainSalt = default)
      {
         ArgumentNullException.ThrowIfNull(vault);
         return new VaultSecretKeyRing(vault, algorithm, purpose, domainSalt, leaveOpen: true);
      }
   }
}
