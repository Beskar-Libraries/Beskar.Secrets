using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Diagnostics;

namespace Beskar.Secrets.Access;

/// <summary>
/// Least-privilege decorator around any <see cref="ISecretVault"/> (single-exe or database-synced cluster)
/// that enforces <see cref="SecretAccessPolicy"/> rules per operation and emits audit events on denials.
/// </summary>
public sealed class ScopedSecretVault : ISecretVault
{
   private readonly ISecretVault _inner;
   private readonly SecretAccessPolicy _policy;
   private readonly TimeProvider _timeProvider;
   private readonly ISecretAuditSink _auditSink;

   /// <summary>Initializes a new <see cref="ScopedSecretVault"/> wrapping <paramref name="inner"/> under <paramref name="policy"/>.</summary>
   public ScopedSecretVault(
      ISecretVault inner,
      SecretAccessPolicy policy,
      TimeProvider? timeProvider = null,
      ISecretAuditSink? auditSink = null)
   {
      ArgumentNullException.ThrowIfNull(inner);
      ArgumentNullException.ThrowIfNull(policy);

      _inner = inner;
      _policy = policy;
      _timeProvider = timeProvider ?? TimeProvider.System;
      _auditSink = auditSink ?? NullSecretAuditSink.Instance;
   }

   /// <summary>Gets the principal identity enforced by this scoped vault view.</summary>
   public string PrincipalName => _policy.PrincipalName;

   /// <inheritdoc />
   public ValueTask<Result<SecretEntry, SecretError>> GetAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default)
   {
      if (!_policy.IsAllowed(name, SecretPermission.Read))
      {
         return ValueTask.FromResult<Result<SecretEntry, SecretError>>(new(Deny(name, SecretPermission.Read, version ?? 0)));
      }

      return _inner.GetAsync(name, version, ct);
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretEntry, SecretError>> GetHistoricalForDecryptionAsync(
      string name,
      uint version,
      CancellationToken ct = default)
   {
      if (!_policy.IsAllowed(name, SecretPermission.Read))
      {
         return ValueTask.FromResult<Result<SecretEntry, SecretError>>(new(Deny(name, SecretPermission.Read, version)));
      }

      return _inner.GetHistoricalForDecryptionAsync(name, version, ct);
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretMetadata, SecretError>> SetAsync(
      string name,
      ReadOnlyMemory<byte> value,
      SecretPutOptions options = default,
      CancellationToken ct = default)
   {
      if (!_policy.IsAllowed(name, SecretPermission.Write))
      {
         return ValueTask.FromResult<Result<SecretMetadata, SecretError>>(new(Deny(name, SecretPermission.Write, 0)));
      }

      return _inner.SetAsync(name, value, options, ct);
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> DeleteAsync(
      string name,
      CancellationToken ct = default)
   {
      if (!_policy.IsAllowed(name, SecretPermission.Delete))
      {
         return ValueTask.FromResult<VoidResult<SecretError>>(new(Deny(name, SecretPermission.Delete, 0)));
      }

      return _inner.DeleteAsync(name, ct);
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> UndeleteAsync(
      string name,
      CancellationToken ct = default)
   {
      if (!_policy.IsAllowed(name, SecretPermission.Undelete))
      {
         return ValueTask.FromResult<VoidResult<SecretError>>(new(Deny(name, SecretPermission.Undelete, 0)));
      }

      return _inner.UndeleteAsync(name, ct);
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> DestroyAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default)
   {
      if (!_policy.IsAllowed(name, SecretPermission.Destroy))
      {
         return ValueTask.FromResult<VoidResult<SecretError>>(new(Deny(name, SecretPermission.Destroy, version ?? 0)));
      }

      return _inner.DestroyAsync(name, version, ct);
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretMetadata, SecretError>> GetMetadataAsync(
      string name,
      CancellationToken ct = default)
   {
      if (!_policy.IsAllowed(name, SecretPermission.ReadMetadata))
      {
         return ValueTask.FromResult<Result<SecretMetadata, SecretError>>(new(Deny(name, SecretPermission.ReadMetadata, 0)));
      }

      return _inner.GetMetadataAsync(name, ct);
   }

   /// <inheritdoc />
   public ValueTask<Result<IReadOnlyList<SecretMetadata>, SecretError>> GetVersionsAsync(
      string name,
      CancellationToken ct = default)
   {
      if (!_policy.IsAllowed(name, SecretPermission.ReadMetadata))
      {
         return ValueTask.FromResult<Result<IReadOnlyList<SecretMetadata>, SecretError>>(new(Deny(name, SecretPermission.ReadMetadata, 0)));
      }

      return _inner.GetVersionsAsync(name, ct);
   }

   /// <inheritdoc />
   public async ValueTask<Result<IReadOnlyList<string>, SecretError>> ListNamesAsync(
      string? prefix = null,
      CancellationToken ct = default)
   {
      var innerResult = await _inner.ListNamesAsync(prefix, ct).ConfigureAwait(false);

      if (innerResult.Failed)
      {
         return innerResult;
      }

      var filtered = new List<string>();
      var all = innerResult.Success!;

      for (var i = 0; i < all.Count; i++)
      {
         if (_policy.IsAllowed(all[i], SecretPermission.List))
         {
            filtered.Add(all[i]);
         }
      }

      return new(filtered);
   }

   /// <inheritdoc />
   public IDisposable Subscribe(ISecretChangeObserver observer)
   {
      ArgumentNullException.ThrowIfNull(observer);
      return _inner.Subscribe(new ScopedSecretChangeFilter(observer, _policy));
   }

   /// <summary>Disposing a scoped view does not dispose the underlying root vault.</summary>
   public void Dispose()
   {
   }

   private SecretError Deny(string secretPath, SecretPermission permission, uint version)
   {
      SecretMetrics.RecordAuthFailure("acl_denied");

      var evt = new SecretAuditEvent(
         _timeProvider.GetUtcNow(),
         SecretAuditAction.AccessDenied,
         $"{_policy.PrincipalName}:{secretPath}",
         version,
         Succeeded: false,
         SecretErrorCode.AccessDenied);

      _auditSink.Record(in evt);

      return SecretError.AccessDenied(
         $"Principal '{_policy.PrincipalName}' is not permitted to perform '{permission}' on '{secretPath}'.");
   }
}
