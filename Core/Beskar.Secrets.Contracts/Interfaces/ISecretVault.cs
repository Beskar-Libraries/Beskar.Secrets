using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Contracts.Interfaces;

/// <summary>
/// Unified asynchronous secret vault contract shared identically by single-exe local vaults,
/// least-privilege scoped views, and database-synced cluster vaults.
/// </summary>
public interface ISecretVault : IDisposable
{
   /// <summary>
   /// Retrieves the latest active version (or a specific historical <paramref name="version"/>) of a named secret.
   /// Caller is responsible for disposing the returned <see cref="SecretEntry"/>.
   /// </summary>
   public ValueTask<Result<SecretEntry, SecretError>> GetAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default);

   /// <summary>
   /// Retrieves a specific historical <paramref name="version"/> of a secret for decryption or envelope rewrapping,
   /// allowing expired-but-not-destroyed versions to still decrypt previously sealed data while still enforcing
   /// deletion, destruction, and access-control policies.
   /// </summary>
   public ValueTask<Result<SecretEntry, SecretError>> GetHistoricalForDecryptionAsync(
      string name,
      uint version,
      CancellationToken ct = default)
      => GetAsync(name, version, ct);

   /// <summary>Stores a new version of a named secret and returns its resulting metadata.</summary>
   public ValueTask<Result<SecretMetadata, SecretError>> SetAsync(
      string name,
      ReadOnlyMemory<byte> value,
      SecretPutOptions options = default,
      CancellationToken ct = default);

   /// <summary>Soft-deletes a named secret while preserving its version history for potential recovery via <see cref="UndeleteAsync"/>.</summary>
   public ValueTask<VoidResult<SecretError>> DeleteAsync(
      string name,
      CancellationToken ct = default);

   /// <summary>Restores a previously soft-deleted secret that has not been permanently destroyed.</summary>
   public ValueTask<VoidResult<SecretError>> UndeleteAsync(
      string name,
      CancellationToken ct = default);

   /// <summary>
   /// Permanently zeroes and destroys a specific secret version (or all versions when <paramref name="version"/> is <see langword="null"/>).
   /// Destroyed versions can never be recovered.
   /// </summary>
   public ValueTask<VoidResult<SecretError>> DestroyAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default);

   /// <summary>Retrieves non-sensitive metadata for the latest version of a named secret without exposing secret bytes.</summary>
   public ValueTask<Result<SecretMetadata, SecretError>> GetMetadataAsync(
      string name,
      CancellationToken ct = default);

   /// <summary>Retrieves non-sensitive metadata for all retained versions of a named secret.</summary>
   public ValueTask<Result<IReadOnlyList<SecretMetadata>, SecretError>> GetVersionsAsync(
      string name,
      CancellationToken ct = default);

   /// <summary>Lists all currently active, non-deleted, non-expired secret names optionally filtered by <paramref name="prefix"/>.</summary>
   public ValueTask<Result<IReadOnlyList<string>, SecretError>> ListNamesAsync(
      string? prefix = null,
      CancellationToken ct = default);

   /// <summary>Subscribes an <see cref="ISecretChangeObserver"/> to live secret mutation notifications.</summary>
   public IDisposable Subscribe(ISecretChangeObserver observer);
}
