using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Buffers;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Memory.Writers;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Bus;
using Beskar.Secrets.Synced.Codecs;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Interfaces;
using Beskar.Secrets.Synced.Models;
using Beskar.Secrets.Synced.Options;
using Beskar.Secrets.Vault;

namespace Beskar.Secrets.Synced.Vault;

/// <summary>
/// Stateless cluster <see cref="ISecretVault"/> backed by an encrypted database log (<see cref="ISecretBackingStore"/>),
/// a hot local L1 RAM cache (<see cref="InMemorySecretVault"/> and <see cref="InMemoryKeyRing"/>), and a pub/sub
/// invalidation bus (<see cref="ISecretInvalidationBus"/>, such as <c>Beskar.Mqtt</c>).
/// Any node can write directly with atomic database CAS, reads execute locally in memory, and monotonic revision
/// watermarks guarantee zero missed revocations even across network disconnects.
/// </summary>
public sealed class SyncedSecretVault : ISecretVault, IAsyncDisposable
{
   private readonly ISecretBackingStore _store;
   private readonly ISecretInvalidationBus _bus;
   private readonly EpochSealingKeyRing _sealingKeys;
   private readonly SyncedSecretVaultOptions _options;
   private readonly InMemorySecretVault _localVault;
   private readonly InMemoryKeyRing _localKeyRing;
   private readonly SyncedVaultKeyRing _keyRingFacade;
   private readonly SemaphoreSlim _startGate = new(1, 1);
   private readonly SemaphoreSlim _syncGate = new(1, 1);
   private readonly CancellationTokenSource _disposeCts = new();
   private readonly HashSet<string> _seenLifecycleFrameHashes = new(StringComparer.Ordinal);

   private IDisposable? _busSubscription;
   private ITimer? _fallbackTimer;
   private long _lastAppliedRevision;
   private int _syncRequested;
   private int _started;
   private int _disposed;

   /// <summary>Initializes a new <see cref="SyncedSecretVault"/>. Call <see cref="StartAsync"/> before serving traffic.</summary>
   public SyncedSecretVault(
      ISecretBackingStore store,
      EpochSealingKeyRing sealingKeys,
      ISecretInvalidationBus? invalidationBus = null,
      SyncedSecretVaultOptions? options = null)
   {
      ArgumentNullException.ThrowIfNull(store);
      ArgumentNullException.ThrowIfNull(sealingKeys);

      _options = options ?? new SyncedSecretVaultOptions();
      ArgumentException.ThrowIfNullOrWhiteSpace(_options.NodeId, nameof(options));
      ArgumentOutOfRangeException.ThrowIfGreaterThan(Encoding.UTF8.GetByteCount(_options.NodeId), ushort.MaxValue, nameof(options));
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(_options.SyncBatchSize);
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(_options.MaxConcurrentWriteRetries);
      ArgumentNullException.ThrowIfNull(_options.TimeProvider, nameof(options));
      ArgumentNullException.ThrowIfNull(_options.AuditSink, nameof(options));

      if (_options.FallbackSyncInterval.HasValue && _options.FallbackSyncInterval.Value <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "FallbackSyncInterval must be positive when specified.");
      }

      if (!_options.SealingAlgorithm.IsFastDefined())
      {
         throw new ArgumentOutOfRangeException(nameof(options), "Unsupported sealing cipher algorithm.");
      }

      _store = store;
      _sealingKeys = sealingKeys;
      _bus = invalidationBus ?? NullSecretInvalidationBus.Instance;
      _localVault = new InMemorySecretVault(_options.TimeProvider, _options.AuditSink);
      _localKeyRing = new InMemoryKeyRing(_options.TimeProvider, _options.AuditSink);
      _keyRingFacade = new SyncedVaultKeyRing(this);
   }

   /// <summary>Gets the logical node identifier for this instance.</summary>
   public string NodeId => _options.NodeId;

   /// <summary>Gets a value indicating whether <see cref="StartAsync"/> has completed successfully.</summary>
   public bool IsStarted => Volatile.Read(ref _started) != 0;

   /// <summary>Gets the highest database log revision applied to this node's local L1 cache.</summary>
   public long LastAppliedRevision => Volatile.Read(ref _lastAppliedRevision);

   /// <summary>Gets the local L1-cached <see cref="IKeyRing"/> facade whose mutations persist to the database and notify peers.</summary>
   public IKeyRing KeyRing => _keyRingFacade;

   internal InMemoryKeyRing LocalKeyRing => _localKeyRing;

   /// <summary>
   /// Initializes the backing store schema, subscribes to invalidation notifications and reconnect callbacks,
   /// hydrates the local L1 RAM cache from the database, and optionally starts the fallback sync timer.
   /// </summary>
   public async ValueTask<VoidResult<SecretError>> StartAsync(CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (Volatile.Read(ref _started) != 0)
      {
         return new();
      }

      using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
      var startToken = linkedCts.Token;

      await _startGate.WaitAsync(startToken).ConfigureAwait(false);

      try
      {
         ThrowIfDisposed();

         if (Volatile.Read(ref _started) != 0)
         {
            return new();
         }

         IDisposable? subscription = null;

         try
         {
            await _store.EnsureInitializedAsync(startToken).ConfigureAwait(false);

            subscription = await _bus.SubscribeAsync(
               OnNotificationReceivedAsync,
               OnBusReconnectedAsync,
               startToken).ConfigureAwait(false);

            Interlocked.Exchange(ref _busSubscription, subscription)?.Dispose();

            if (Volatile.Read(ref _disposed) != 0)
            {
               Interlocked.Exchange(ref _busSubscription, null)?.Dispose();
               throw new ObjectDisposedException(nameof(SyncedSecretVault));
            }

            var initialSync = await SyncInternalAsync(startToken).ConfigureAwait(false);

            if (initialSync.Failed)
            {
               Interlocked.Exchange(ref _busSubscription, null)?.Dispose();
               return initialSync;
            }

            Volatile.Write(ref _started, 1);
            _localVault.NotifyActiveSecrets();

            if (_options.FallbackSyncInterval.HasValue)
            {
               _fallbackTimer = _options.TimeProvider.CreateTimer(
                  static state =>
                  {
                     var self = (SyncedSecretVault)state!;
                     _ = self.TryBackgroundSyncAsync();
                  },
                  this,
                  _options.FallbackSyncInterval.Value,
                  _options.FallbackSyncInterval.Value);
            }

            return new();
         }
         catch
         {
            if (subscription is not null)
            {
               Interlocked.Exchange(ref _busSubscription, null)?.Dispose();
            }

            throw;
         }
      }
      finally
      {
         _startGate.Release();
      }
   }

   /// <summary>
   /// Pulls and applies all encrypted database mutations newer than <see cref="LastAppliedRevision"/>
   /// using single-flight coalescing so concurrent invalidation bursts collapse cleanly.
   /// </summary>
   public ValueTask<VoidResult<SecretError>> SyncAsync(CancellationToken ct = default)
   {
      ThrowIfDisposed();
      return SyncInternalAsync(ct);
   }

   /// <summary>
   /// Compacts all committed database log entries up to the latest revision into a single encrypted snapshot
   /// sealed under the current active epoch, physically scrubbing destroyed secrets, revoked key bytes,
   /// and historical log rows from the backing database.
   /// </summary>
   public async ValueTask<Result<long, SecretError>> CompactAsync(CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return new(CreateNotStartedError());
      }

      using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
      var compactToken = linkedCts.Token;

      long revision;
      uint epoch;
      byte[] ciphertext;
      var deferredEvents = new List<SecretChangeEvent>();

      Volatile.Write(ref _syncRequested, 1);
      await _syncGate.WaitAsync(compactToken).ConfigureAwait(false);

      try
      {
         var syncResult = await SyncUnderGateAsync(compactToken, deferredEvents).ConfigureAwait(false);

         if (syncResult.Failed)
         {
            return new(syncResult.Error);
         }

         revision = Volatile.Read(ref _lastAppliedRevision);

         if (revision == 0)
         {
            return new(0L);
         }

         var sealedSnap = BuildSealedSnapshot(revision);

         if (sealedSnap.Failed)
         {
            return new(sealedSnap.Error);
         }

         epoch = sealedSnap.Success.Epoch;
         ciphertext = sealedSnap.Success.Ciphertext;
      }
      finally
      {
         _syncGate.Release();

         if (deferredEvents.Count > 0)
         {
            _localVault.NotifyDeferredBatch(deferredEvents);
         }
      }

      var now = _options.TimeProvider.GetUtcNow();
      var saveResult = await _store.SaveSnapshotAndCompactAsync(
         revision,
         epoch,
         now.UtcTicks,
         ciphertext,
         compactToken).ConfigureAwait(false);

      var auditVersion = (uint)Math.Min((ulong)revision, uint.MaxValue);

      if (saveResult.Failed)
      {
         if (saveResult.Error.Code == SecretErrorCode.OperationGuarded)
         {
            SecretMetrics.RecordGuardedOperation("snapshot_epoch_downgrade");
            EmitAudit(SecretAuditAction.OperationGuarded, "cluster:compaction", auditVersion, succeeded: false, SecretErrorCode.OperationGuarded);
         }
         else
         {
            EmitAudit(SecretAuditAction.VaultCompacted, "cluster:compaction", auditVersion, succeeded: false, saveResult.Error.Code);
         }

         return new(saveResult.Error);
      }

      EmitAudit(SecretAuditAction.VaultCompacted, "cluster:compaction", auditVersion, succeeded: true);
      return new(revision);
   }

   /// <summary>
   /// Safely retires a historical sealing epoch only after verifying that zero rows or snapshots in the
   /// backing database still reference <paramref name="epoch"/>. Prevents locking cold nodes out of the database.
   /// </summary>
   public async ValueTask<VoidResult<SecretError>> RetireSealingEpochSafeAsync(
      uint epoch,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return new(CreateNotStartedError());
      }

      var syncResult = await SyncInternalAsync(ct).ConfigureAwait(false);

      if (syncResult.Failed)
      {
         return syncResult;
      }

      var referenced = await _store.GetReferencedEpochsAsync(ct).ConfigureAwait(false);

      for (var i = 0; i < referenced.Count; i++)
      {
         if (referenced[i] == epoch)
         {
            SecretMetrics.RecordGuardedOperation("retire_referenced_epoch");
            EmitAudit(SecretAuditAction.OperationGuarded, "cluster:sealing-epoch", epoch, succeeded: false, SecretErrorCode.OperationGuarded);
            return new(SecretError.OperationGuarded(
               $"Sealing epoch {epoch.ToString(CultureInfo.InvariantCulture)} is still referenced by rows or snapshots in the backing store. Promote a newer epoch and call CompactAsync() before retiring epoch {epoch.ToString(CultureInfo.InvariantCulture)}."));
         }
      }

      var retireResult = _sealingKeys.RetireEpoch(epoch);

      if (retireResult.Failed)
      {
         if (retireResult.Error.Code == SecretErrorCode.OperationGuarded)
         {
            SecretMetrics.RecordGuardedOperation("retire_active_epoch");
            EmitAudit(SecretAuditAction.OperationGuarded, "cluster:sealing-epoch", epoch, succeeded: false, SecretErrorCode.OperationGuarded);
         }

         return retireResult;
      }

      EmitAudit(SecretAuditAction.ClusterKeyRotated, "cluster:sealing-epoch", epoch, succeeded: true);
      return new();
   }

   /// <summary>Returns a live operational health and replication-lag diagnostics snapshot for this node.</summary>
   public async ValueTask<SyncedVaultHealth> GetHealthAsync(CancellationToken ct = default)
   {
      ThrowIfDisposed();

      var localRev = Volatile.Read(ref _lastAppliedRevision);

      if (!IsStarted)
      {
         return new SyncedVaultHealth(
            _options.NodeId,
            localRev,
            StoreRevision: localRev,
            ReplicationLag: 0L,
            _sealingKeys.CurrentEpoch,
            ActiveSecretCount: 0,
            KeyVersionCount: 0,
            IsHealthy: false);
      }

      var storeRev = await _store.GetLatestRevisionAsync(ct).ConfigureAwait(false);
      var lag = Math.Max(0L, storeRev - localRev);
      var activeSecrets = _localVault.ListNames().Count;
      var keyVersions = _localKeyRing.ListKeys().Count;

      return new SyncedVaultHealth(
         _options.NodeId,
         localRev,
         storeRev,
         lag,
         _sealingKeys.CurrentEpoch,
         activeSecrets,
         keyVersions,
         IsHealthy: Volatile.Read(ref _started) != 0 && Volatile.Read(ref _disposed) == 0);
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretEntry, SecretError>> GetAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return ValueTask.FromResult<Result<SecretEntry, SecretError>>(new(CreateNotStartedError()));
      }

      return ValueTask.FromResult(_localVault.Get(name, version));
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretEntry, SecretError>> GetHistoricalForDecryptionAsync(
      string name,
      uint version,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return ValueTask.FromResult<Result<SecretEntry, SecretError>>(new(CreateNotStartedError()));
      }

      return ValueTask.FromResult(_localVault.Get(name, version, includeExpired: true));
   }

   /// <inheritdoc />
   public async ValueTask<Result<SecretMetadata, SecretError>> SetAsync(
      string name,
      ReadOnlyMemory<byte> value,
      SecretPutOptions options = default,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return new(CreateNotStartedError());
      }

      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      if (options.MaxVersions < 0)
      {
         return new(SecretError.InvalidArgument("MaxVersions must not be negative."));
      }

      if (options.TimeToLive.HasValue && options.TimeToLive.Value <= TimeSpan.Zero)
      {
         return new(SecretError.InvalidArgument("TimeToLive must be greater than zero."));
      }

      if (options.Tags is not null)
      {
         foreach (var pair in options.Tags)
         {
            if (pair.Key is null || pair.Value is null)
            {
               return new(SecretError.InvalidArgument("Secret tag keys and values must not be null."));
            }
         }
      }

      var maxAttempts = options.ExpectedVersion.HasValue ? 1 : Math.Max(1, _options.MaxConcurrentWriteRetries);

      for (var attempt = 0; attempt < maxAttempts; attempt++)
      {
         var syncBefore = await SyncInternalAsync(ct).ConfigureAwait(false);

         if (syncBefore.Failed)
         {
            return new(syncBefore.Error);
         }

         var currentHead = GetLocalSecretHeadVersion(name);

         if (options.ExpectedVersion.HasValue && options.ExpectedVersion.Value != currentHead)
         {
            return new(SecretError.VersionConflict(
               $"Secret '{name}' expected version {options.ExpectedVersion.Value.ToString(CultureInfo.InvariantCulture)}, but current version is {currentHead.ToString(CultureInfo.InvariantCulture)}."));
         }

         if (options.MaxVersions > 0 && IsSecretRetainProtected(name, options.Tags))
         {
            SecretMetrics.RecordGuardedOperation("byok_max_versions_prune");
            EmitAudit(SecretAuditAction.OperationGuarded, name, currentHead, succeeded: false, SecretErrorCode.OperationGuarded);
            return new(SecretError.OperationGuarded(
               $"Secret '{name}' is protected by '{SecretPutOptions.RetainAllVersionsTag}'; setting MaxVersions > 0 would permanently prune historical encryption key versions."));
         }

         if (currentHead == uint.MaxValue)
         {
            return new(SecretError.InvalidArgument($"Secret '{name}' has reached maximum version limit."));
         }

         var nextVersion = currentHead + 1;
         var now = _options.TimeProvider.GetUtcNow();

         if (!TryComputeExpiresAt(now, options.TimeToLive, out var expiresAt))
         {
            return new(SecretError.InvalidArgument("TimeToLive exceeds the maximum representable timestamp."));
         }

         var sealedRow = SecretSyncPayloadCodec.SealPutSecret(
            _sealingKeys,
            _options.SealingAlgorithm,
            name,
            nextVersion,
            value.Span,
            now,
            expiresAt,
            options.MaxVersions,
            options.Tags);

         if (sealedRow.Failed)
         {
            return new(sealedRow.Error);
         }

         var appendResult = await _store.AppendMutationAsync(
            SyncedEntityKind.Secret,
            name,
            nextVersion,
            sealedRow.Success.Epoch,
            now.UtcTicks,
            sealedRow.Success.Ciphertext,
            advancesHeadVersion: true,
            expectedHeadVersion: currentHead,
            ct).ConfigureAwait(false);

         if (appendResult.Failed)
         {
            if (appendResult.Error.Code == SecretErrorCode.VersionConflict && !options.ExpectedVersion.HasValue && attempt + 1 < maxAttempts)
            {
               continue;
            }

            return new(appendResult.Error);
         }

         var notification = new SecretSyncNotification(appendResult.Success, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, name, _options.NodeId);
         VoidResult<SecretError> syncAfter;

         try
         {
            syncAfter = await SyncAsync(ct).ConfigureAwait(false);
         }
         finally
         {
            await PublishInvalidationBestEffortAsync(notification).ConfigureAwait(false);
         }

         if (syncAfter.Failed)
         {
            return new(syncAfter.Error);
         }

         var versionsAfter = _localVault.GetVersions(name);

         if (versionsAfter.IsSuccess)
         {
            var list = versionsAfter.Success!;

            for (var i = list.Count - 1; i >= 0; i--)
            {
               if (list[i].Version == nextVersion)
               {
                  return new(list[i]);
               }
            }
         }

         return new(new SecretMetadata(name, nextVersion, now, expiresAt, IsDeleted: false, IsDestroyed: false, options.Tags));
      }

      return new(SecretError.VersionConflict($"Secret '{name}' exceeded concurrent write retry limit."));
   }

   /// <inheritdoc />
   public async ValueTask<VoidResult<SecretError>> DeleteAsync(
      string name,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return new(CreateNotStartedError());
      }

      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      var syncBefore = await SyncInternalAsync(ct).ConfigureAwait(false);

      if (syncBefore.Failed)
      {
         return syncBefore;
      }

      var metaResult = _localVault.GetMetadata(name);

      if (metaResult.Failed)
      {
         return new(metaResult.Error);
      }

      var now = _options.TimeProvider.GetUtcNow();
      var sealedRow = SecretSyncPayloadCodec.SealSecretLifecycleMutation(
         _sealingKeys,
         _options.SealingAlgorithm,
         SyncedMutationKind.DeleteSecret,
         name,
         metaResult.Success.Version,
         now);

      if (sealedRow.Failed)
      {
         return new(sealedRow.Error);
      }

      var appendResult = await _store.AppendMutationAsync(
         SyncedEntityKind.Secret,
         name,
         metaResult.Success.Version,
         sealedRow.Success.Epoch,
         now.UtcTicks,
         sealedRow.Success.Ciphertext,
         advancesHeadVersion: false,
         expectedHeadVersion: metaResult.Success.Version,
         ct).ConfigureAwait(false);

      if (appendResult.Failed)
      {
         return new(appendResult.Error);
      }

      var notification = new SecretSyncNotification(appendResult.Success, SyncedEntityKind.Secret, SyncedMutationKind.DeleteSecret, name, _options.NodeId);
      VoidResult<SecretError> syncAfter;

      try
      {
         syncAfter = await SyncAsync(ct).ConfigureAwait(false);
      }
      finally
      {
         await PublishInvalidationBestEffortAsync(notification).ConfigureAwait(false);
      }

      if (syncAfter.Failed)
      {
         return syncAfter;
      }

      return new();
   }

   /// <inheritdoc />
   public async ValueTask<VoidResult<SecretError>> UndeleteAsync(
      string name,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return new(CreateNotStartedError());
      }

      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      var syncBefore = await SyncInternalAsync(ct).ConfigureAwait(false);

      if (syncBefore.Failed)
      {
         return syncBefore;
      }

      var versionsResult = _localVault.GetVersions(name);

      if (versionsResult.Failed)
      {
         return new(versionsResult.Error);
      }

      var latest = versionsResult.Success![^1];

      if (latest.IsDestroyed)
      {
         return new(SecretError.Create(SecretErrorCode.SecretDestroyed, $"Secret '{name}' has been permanently destroyed and cannot be undeleted."));
      }

      if (!latest.IsDeleted)
      {
         return new();
      }

      var now = _options.TimeProvider.GetUtcNow();
      var sealedRow = SecretSyncPayloadCodec.SealSecretLifecycleMutation(
         _sealingKeys,
         _options.SealingAlgorithm,
         SyncedMutationKind.UndeleteSecret,
         name,
         latest.Version,
         now);

      if (sealedRow.Failed)
      {
         return new(sealedRow.Error);
      }

      var appendResult = await _store.AppendMutationAsync(
         SyncedEntityKind.Secret,
         name,
         latest.Version,
         sealedRow.Success.Epoch,
         now.UtcTicks,
         sealedRow.Success.Ciphertext,
         advancesHeadVersion: false,
         expectedHeadVersion: latest.Version,
         ct).ConfigureAwait(false);

      if (appendResult.Failed)
      {
         return new(appendResult.Error);
      }

      var notification = new SecretSyncNotification(appendResult.Success, SyncedEntityKind.Secret, SyncedMutationKind.UndeleteSecret, name, _options.NodeId);
      VoidResult<SecretError> syncAfter;

      try
      {
         syncAfter = await SyncAsync(ct).ConfigureAwait(false);
      }
      finally
      {
         await PublishInvalidationBestEffortAsync(notification).ConfigureAwait(false);
      }

      if (syncAfter.Failed)
      {
         return syncAfter;
      }

      return new();
   }

   /// <inheritdoc />
   public async ValueTask<VoidResult<SecretError>> DestroyAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return new(CreateNotStartedError());
      }

      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      var syncBefore = await SyncInternalAsync(ct).ConfigureAwait(false);

      if (syncBefore.Failed)
      {
         return syncBefore;
      }

      var versionsResult = _localVault.GetVersions(name);

      if (versionsResult.Failed)
      {
         return new(versionsResult.Error);
      }

      if (version.HasValue && !ContainsVersion(versionsResult.Success!, version.Value))
      {
         return new(SecretError.NotFound(name));
      }

      var now = _options.TimeProvider.GetUtcNow();
      var sealedRow = SecretSyncPayloadCodec.SealDestroySecret(
         _sealingKeys,
         _options.SealingAlgorithm,
         name,
         version,
         now);

      if (sealedRow.Failed)
      {
         return new(sealedRow.Error);
      }

      uint? expectedHead = version.HasValue ? null : versionsResult.Success![^1].Version;

      var appendResult = await _store.AppendMutationAsync(
         SyncedEntityKind.Secret,
         name,
         version ?? 0u,
         sealedRow.Success.Epoch,
         now.UtcTicks,
         sealedRow.Success.Ciphertext,
         advancesHeadVersion: false,
         expectedHeadVersion: expectedHead,
         ct).ConfigureAwait(false);

      if (appendResult.Failed)
      {
         return new(appendResult.Error);
      }

      var notification = new SecretSyncNotification(appendResult.Success, SyncedEntityKind.Secret, SyncedMutationKind.DestroySecret, name, _options.NodeId);
      VoidResult<SecretError> syncAfter;

      try
      {
         syncAfter = await SyncAsync(ct).ConfigureAwait(false);
      }
      finally
      {
         await PublishInvalidationBestEffortAsync(notification).ConfigureAwait(false);
      }

      if (syncAfter.Failed)
      {
         return syncAfter;
      }

      return new();
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretMetadata, SecretError>> GetMetadataAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return ValueTask.FromResult<Result<SecretMetadata, SecretError>>(new(CreateNotStartedError()));
      }

      return ValueTask.FromResult(_localVault.GetMetadata(name));
   }

   /// <inheritdoc />
   public ValueTask<Result<IReadOnlyList<SecretMetadata>, SecretError>> GetVersionsAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return ValueTask.FromResult<Result<IReadOnlyList<SecretMetadata>, SecretError>>(new(CreateNotStartedError()));
      }

      return ValueTask.FromResult(_localVault.GetVersions(name));
   }

   /// <inheritdoc />
   public ValueTask<Result<IReadOnlyList<string>, SecretError>> ListNamesAsync(
      string? prefix = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return ValueTask.FromResult<Result<IReadOnlyList<string>, SecretError>>(new(CreateNotStartedError()));
      }

      return ValueTask.FromResult<Result<IReadOnlyList<string>, SecretError>>(new(_localVault.ListNames(prefix)));
   }

   /// <inheritdoc />
   public IDisposable Subscribe(ISecretChangeObserver observer)
      => _localVault.Subscribe(observer);

   /// <summary>Creates version 1 of a cryptographic key family in the encrypted database and broadcasts an invalidation.</summary>
   public async ValueTask<Result<KeyVersionInfo, SecretError>> CreateKeyAsync(
      string keyName,
      CipherAlgorithm algorithm = CipherAlgorithm.Aes256Gcm,
      KeyPurpose purpose = KeyPurpose.EnvelopeEncryption,
      TimeSpan? lifetime = null,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return new(CreateNotStartedError());
      }

      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (!algorithm.IsFastDefined() || !purpose.IsFastDefined())
      {
         return new(SecretError.InvalidArgument("Unsupported key algorithm or purpose."));
      }

      if (lifetime.HasValue && lifetime.Value <= TimeSpan.Zero)
      {
         return new(SecretError.InvalidArgument("Key lifetime must be greater than zero."));
      }

      var syncBefore = await SyncAsync(ct).ConfigureAwait(false);

      if (syncBefore.Failed)
      {
         return new(syncBefore.Error);
      }

      var now = _options.TimeProvider.GetUtcNow();

      if (!TryComputeExpiresAt(now, lifetime, out var expiresAt))
      {
         return new(SecretError.InvalidArgument("Key lifetime exceeds the maximum representable timestamp."));
      }

      using var rawKey = SecretLease.CreateRandom(AeadCipher.KeySizeBytes);
      var sealedRow = SecretSyncPayloadCodec.SealCreateKey(
         _sealingKeys,
         _options.SealingAlgorithm,
         keyName,
         rawKey.AsSpan(),
         algorithm,
         purpose,
         now,
         expiresAt);

      if (sealedRow.Failed)
      {
         return new(sealedRow.Error);
      }

      var appendResult = await _store.AppendMutationAsync(
         SyncedEntityKind.Key,
         keyName,
         recordVersion: 1u,
         sealedRow.Success.Epoch,
         now.UtcTicks,
         sealedRow.Success.Ciphertext,
         advancesHeadVersion: true,
         expectedHeadVersion: 0u,
         ct).ConfigureAwait(false);

      if (appendResult.Failed)
      {
         return new(appendResult.Error);
      }

      var notification = new SecretSyncNotification(appendResult.Success, SyncedEntityKind.Key, SyncedMutationKind.CreateKey, keyName, _options.NodeId);
      VoidResult<SecretError> syncAfter;

      try
      {
         syncAfter = await SyncAsync(ct).ConfigureAwait(false);
      }
      finally
      {
         await PublishInvalidationBestEffortAsync(notification).ConfigureAwait(false);
      }

      if (syncAfter.Failed)
      {
         return new(syncAfter.Error);
      }

      return new(new KeyVersionInfo(keyName, 1u, algorithm, purpose, KeyVersionState.Active, now, expiresAt));
   }

   /// <summary>Rotates an existing key family in the encrypted database and broadcasts an invalidation to all peers.</summary>
   public async ValueTask<Result<KeyVersionInfo, SecretError>> RotateKeyAsync(
      string keyName,
      CipherAlgorithm? newAlgorithm = null,
      TimeSpan? lifetime = null,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return new(CreateNotStartedError());
      }

      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (newAlgorithm.HasValue && !newAlgorithm.Value.IsFastDefined())
      {
         return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported cipher algorithm."));
      }

      if (lifetime.HasValue && lifetime.Value <= TimeSpan.Zero)
      {
         return new(SecretError.InvalidArgument("Key lifetime must be greater than zero."));
      }

      var maxAttempts = Math.Max(1, _options.MaxConcurrentWriteRetries);

      for (var attempt = 0; attempt < maxAttempts; attempt++)
      {
         var syncBefore = await SyncAsync(ct).ConfigureAwait(false);

         if (syncBefore.Failed)
         {
            return new(syncBefore.Error);
         }

         var currentHead = GetLocalKeyHeadVersion(keyName);

         if (currentHead == 0)
         {
            return new(SecretError.KeyNotFound(keyName));
         }

         if (currentHead == uint.MaxValue)
         {
            return new(SecretError.InvalidArgument($"Key '{keyName}' has reached maximum version limit."));
         }

         var nextVersion = currentHead + 1;
         var now = _options.TimeProvider.GetUtcNow();

         if (!TryComputeExpiresAt(now, lifetime, out var expectedExpiresAt))
         {
            return new(SecretError.InvalidArgument("Key lifetime exceeds the maximum representable timestamp."));
         }

         using var rawKey = SecretLease.CreateRandom(AeadCipher.KeySizeBytes);
         var sealedRow = SecretSyncPayloadCodec.SealRotateKey(
            _sealingKeys,
            _options.SealingAlgorithm,
            keyName,
            nextVersion,
            rawKey.AsSpan(),
            newAlgorithm,
            now,
            lifetime);

         if (sealedRow.Failed)
         {
            return new(sealedRow.Error);
         }

         var appendResult = await _store.AppendMutationAsync(
            SyncedEntityKind.Key,
            keyName,
            nextVersion,
            sealedRow.Success.Epoch,
            now.UtcTicks,
            sealedRow.Success.Ciphertext,
            advancesHeadVersion: true,
            expectedHeadVersion: currentHead,
            ct).ConfigureAwait(false);

         if (appendResult.Failed)
         {
            if (appendResult.Error.Code == SecretErrorCode.VersionConflict && attempt + 1 < maxAttempts)
            {
               continue;
            }

            return new(appendResult.Error);
         }

         var notification = new SecretSyncNotification(appendResult.Success, SyncedEntityKind.Key, SyncedMutationKind.RotateKey, keyName, _options.NodeId);
         VoidResult<SecretError> syncAfter;

         try
         {
            syncAfter = await SyncAsync(ct).ConfigureAwait(false);
         }
         finally
         {
            await PublishInvalidationBestEffortAsync(notification).ConfigureAwait(false);
         }

         if (syncAfter.Failed)
         {
            return new(syncAfter.Error);
         }

         if (TryFindLocalKeyVersion(keyName, nextVersion, out var createdInfo))
         {
            return new(createdInfo);
         }

         var fallbackPrimary = _localKeyRing.GetPrimaryKeyInfo(keyName);

         if (fallbackPrimary.IsSuccess)
         {
            return fallbackPrimary;
         }

         return new(new KeyVersionInfo(keyName, nextVersion, newAlgorithm ?? CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, KeyVersionState.Active, now, expectedExpiresAt));
      }

      return new(SecretError.VersionConflict($"Key '{keyName}' exceeded concurrent rotation retry limit."));
   }

   /// <summary>
   /// Permanently revokes a specific non-active key version in the encrypted database and broadcasts an invalidation to all peers.
   /// Refuses to revoke the active primary version; use the overload accepting <c>allowRevokeActive</c> for emergency revocation.
   /// </summary>
   public ValueTask<VoidResult<SecretError>> RevokeKeyAsync(
      string keyName,
      uint version,
      CancellationToken ct = default)
      => RevokeKeyAsync(keyName, version, allowRevokeActive: false, ct);

   /// <summary>
   /// Permanently revokes a specific key version in the encrypted database and broadcasts an invalidation to all peers,
   /// optionally permitting emergency compromise revocation of the active primary version when <paramref name="allowRevokeActive"/> is <see langword="true"/>.
   /// </summary>
   public async ValueTask<VoidResult<SecretError>> RevokeKeyAsync(
      string keyName,
      uint version,
      bool allowRevokeActive,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (!IsStarted)
      {
         return new(CreateNotStartedError());
      }

      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      var syncBefore = await SyncInternalAsync(ct).ConfigureAwait(false);

      if (syncBefore.Failed)
      {
         return syncBefore;
      }

      var headVersion = GetLocalKeyHeadVersion(keyName);

      if (headVersion < version || version == 0)
      {
         return new(SecretError.KeyNotFound(keyName, version));
      }

      if (!allowRevokeActive)
      {
         var primary = _localKeyRing.GetPrimaryKeyInfo(keyName);

         if (primary.IsSuccess && primary.Success.Version == version)
         {
            SecretMetrics.RecordGuardedOperation("revoke_active_key");
            EmitAudit(SecretAuditAction.OperationGuarded, keyName, version, succeeded: false, SecretErrorCode.OperationGuarded);
            return new(SecretError.OperationGuarded(
               $"Refusing to revoke active primary key '{keyName}' version {version.ToString(CultureInfo.InvariantCulture)}. Rotate to a new version first, or pass allowRevokeActive: true."));
         }
      }

      var now = _options.TimeProvider.GetUtcNow();
      var sealedRow = SecretSyncPayloadCodec.SealRevokeKey(
         _sealingKeys,
         _options.SealingAlgorithm,
         keyName,
         version);

      if (sealedRow.Failed)
      {
         return new(sealedRow.Error);
      }

      var appendResult = await _store.AppendMutationAsync(
         SyncedEntityKind.Key,
         keyName,
         version,
         sealedRow.Success.Epoch,
         now.UtcTicks,
         sealedRow.Success.Ciphertext,
         advancesHeadVersion: false,
         expectedHeadVersion: allowRevokeActive ? null : headVersion,
         ct).ConfigureAwait(false);

      if (appendResult.Failed)
      {
         return new(appendResult.Error);
      }

      var notification = new SecretSyncNotification(appendResult.Success, SyncedEntityKind.Key, SyncedMutationKind.RevokeKey, keyName, _options.NodeId);
      VoidResult<SecretError> syncAfter;

      try
      {
         syncAfter = await SyncAsync(ct).ConfigureAwait(false);
      }
      finally
      {
         await PublishInvalidationBestEffortAsync(notification).ConfigureAwait(false);
      }

      if (syncAfter.Failed)
      {
         return syncAfter;
      }

      return new();
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      Interlocked.Exchange(ref _fallbackTimer, null)?.Dispose();
      Interlocked.Exchange(ref _busSubscription, null)?.Dispose();
      _disposeCts.Cancel();

      var startAcquired = false;
      var syncAcquired = false;

      try
      {
         startAcquired = _startGate.Wait(TimeSpan.FromSeconds(2));
         syncAcquired = _syncGate.Wait(TimeSpan.FromSeconds(2));
      }
      catch (ObjectDisposedException)
      {
         // ignored
      }

      Interlocked.Exchange(ref _fallbackTimer, null)?.Dispose();
      Interlocked.Exchange(ref _busSubscription, null)?.Dispose();

      try
      {
         _localVault.Dispose();
         _localKeyRing.Dispose();
      }
      finally
      {
         if (syncAcquired)
         {
            _syncGate.Release();
            _syncGate.Dispose();
         }

         if (startAcquired)
         {
            _startGate.Release();
            _startGate.Dispose();
         }

         if (startAcquired && syncAcquired)
         {
            _disposeCts.Dispose();
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      var initialTimer = Interlocked.Exchange(ref _fallbackTimer, null);

      if (initialTimer is not null)
      {
         await initialTimer.DisposeAsync().ConfigureAwait(false);
      }

      Interlocked.Exchange(ref _busSubscription, null)?.Dispose();
      await _disposeCts.CancelAsync().ConfigureAwait(false);

      var startAcquired = false;
      var syncAcquired = false;

      try
      {
         startAcquired = await _startGate.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
         syncAcquired = await _syncGate.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
      }
      catch (ObjectDisposedException)
      {
         // ignored
      }

      var postStartTimer = Interlocked.Exchange(ref _fallbackTimer, null);

      if (postStartTimer is not null)
      {
         await postStartTimer.DisposeAsync().ConfigureAwait(false);
      }

      Interlocked.Exchange(ref _busSubscription, null)?.Dispose();

      try
      {
         _localVault.Dispose();
         _localKeyRing.Dispose();
      }
      finally
      {
         if (syncAcquired)
         {
            _syncGate.Release();
            _syncGate.Dispose();
         }

         if (startAcquired)
         {
            _startGate.Release();
            _startGate.Dispose();
         }

         if (startAcquired && syncAcquired)
         {
            _disposeCts.Dispose();
         }
      }
   }

   internal static SecretError CreateNotStartedError()
      => SecretError.VaultSealed("SyncedSecretVault has not been started. Call StartAsync() before accessing secrets or keys.");

   private async ValueTask<VoidResult<SecretError>> SyncInternalAsync(CancellationToken ct)
   {
      Volatile.Write(ref _syncRequested, 1);
      using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
      var syncToken = linkedCts.Token;
      var deferredEvents = new List<SecretChangeEvent>();

      await _syncGate.WaitAsync(syncToken).ConfigureAwait(false);

      try
      {
         return await SyncUnderGateAsync(syncToken, deferredEvents).ConfigureAwait(false);
      }
      finally
      {
         _syncGate.Release();

         if (deferredEvents.Count > 0)
         {
            _localVault.NotifyDeferredBatch(deferredEvents);
         }
      }
   }

   private async ValueTask<VoidResult<SecretError>> SyncUnderGateAsync(
      CancellationToken syncToken,
      List<SecretChangeEvent> deferredEvents)
   {
      while (Interlocked.Exchange(ref _syncRequested, 0) != 0)
      {
         if (Volatile.Read(ref _lastAppliedRevision) == 0)
         {
            var snapResult = await TryRestoreNewerSnapshotAsync(syncToken, deferredEvents).ConfigureAwait(false);

            if (snapResult.Failed)
            {
               return snapResult;
            }
         }

         while (true)
         {
            syncToken.ThrowIfCancellationRequested();

            var cursor = Volatile.Read(ref _lastAppliedRevision);
            var batch = await _store.ReadChangesSinceAsync(cursor, _options.SyncBatchSize, syncToken).ConfigureAwait(false);

            if (batch.Count == 0)
            {
               var catchUpSnap = await TryRestoreNewerSnapshotAsync(syncToken, deferredEvents).ConfigureAwait(false);

               if (catchUpSnap.Failed)
               {
                  return catchUpSnap;
               }

               if (Volatile.Read(ref _lastAppliedRevision) > cursor)
               {
                  continue;
               }

               break;
            }

            if (batch[0].Revision > cursor + 1)
            {
               var gapSnap = await TryRestoreNewerSnapshotAsync(syncToken, deferredEvents).ConfigureAwait(false);

               if (gapSnap.Failed)
               {
                  return gapSnap;
               }

               if (Volatile.Read(ref _lastAppliedRevision) > cursor)
               {
                  continue;
               }
            }

            for (var i = 0; i < batch.Count; i++)
            {
               var record = batch[i];

               if (record.Revision <= Volatile.Read(ref _lastAppliedRevision))
               {
                  continue;
               }

               var applyResult = ApplyEncryptedRecord(in record, deferredEvents);

               if (applyResult.Failed)
               {
                  return applyResult;
               }

               Volatile.Write(ref _lastAppliedRevision, record.Revision);
            }

            if (batch.Count < _options.SyncBatchSize)
            {
               break;
            }
         }
      }

      return new();
   }

   private Result<(uint Epoch, byte[] Ciphertext), SecretError> BuildSealedSnapshot(long revision)
   {
      using var secretsSnap = _localVault.ExportBinarySnapshot();
      using var keysSnap = _localKeyRing.ExportBinarySnapshot();

      var combinedLen = checked(8 + secretsSnap.Length + keysSnap.Length);
      using var combinedOwner = new SpanOwner<byte>(combinedLen, clearArray: true);

      try
      {
         using var writer = new ByteWriter(combinedOwner.Span);
         writer.WriteBigEndian(secretsSnap.Length);
         writer.WriteBigEndian(keysSnap.Length);
         writer.WriteBytes(secretsSnap.AsSpan());
         writer.WriteBytes(keysSnap.AsSpan());

         return SecretSyncPayloadCodec.SealSnapshot(_sealingKeys, _options.SealingAlgorithm, revision, writer.WrittenSpan);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(combinedOwner.Span);
      }
   }

   private async ValueTask OnNotificationReceivedAsync(SecretSyncNotification notification)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      if (notification.Revision <= Volatile.Read(ref _lastAppliedRevision))
      {
         return;
      }

      await TryBackgroundSyncAsync().ConfigureAwait(false);
   }

   private async ValueTask OnBusReconnectedAsync()
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      await TryBackgroundSyncAsync().ConfigureAwait(false);
   }

   private async Task TryBackgroundSyncAsync()
   {
      try
      {
         if (Volatile.Read(ref _disposed) != 0)
         {
            return;
         }

         await SyncAsync(CancellationToken.None).ConfigureAwait(false);
      }
      catch (Exception)
      {
         // ignored
      }
   }

   private async ValueTask PublishInvalidationBestEffortAsync(SecretSyncNotification notification)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      try
      {
         using var publishCts = CancellationTokenSource.CreateLinkedTokenSource(_disposeCts.Token);
         publishCts.CancelAfter(TimeSpan.FromSeconds(2));
         await _bus.PublishAsync(notification, publishCts.Token).ConfigureAwait(false);
      }
      catch (Exception)
      {
         // ignored
      }
   }

   private async ValueTask<VoidResult<SecretError>> TryRestoreNewerSnapshotAsync(
      CancellationToken ct,
      List<SecretChangeEvent> deferredEvents)
   {
      var cursor = Volatile.Read(ref _lastAppliedRevision);
      var latestSnap = await _store.ReadLatestSnapshotAsync(ct).ConfigureAwait(false);

      if (!latestSnap.HasValue || latestSnap.Value.SnapshotRevision <= cursor)
      {
         return new();
      }

      var snapRestore = RestoreFromSnapshot(latestSnap.Value, notifyObservers: cursor > 0, deferredEvents);

      if (snapRestore.Failed)
      {
         return snapRestore;
      }

      Volatile.Write(ref _lastAppliedRevision, latestSnap.Value.SnapshotRevision);
      return new();
   }

   private VoidResult<SecretError> RestoreFromSnapshot(
      in EncryptedBackingSnapshot snapshot,
      bool notifyObservers,
      List<SecretChangeEvent> deferredEvents)
   {
      var unsealResult = SecretSyncPayloadCodec.UnsealSnapshot(_sealingKeys, in snapshot);

      if (unsealResult.Failed)
      {
         return new(unsealResult.Error);
      }

      using var plainLease = unsealResult.Success!;
      var reader = new ByteReader(plainLease.AsSpan());

      if (reader.BytesRemaining < 8)
      {
         return new(SecretError.CorruptedData("Decrypted snapshot header is truncated."));
      }

      var secretsLen = reader.ReadBigEndian<int>();
      var keysLen = reader.ReadBigEndian<int>();

      if (secretsLen < 0 || keysLen < 0 || (long)secretsLen + keysLen != reader.BytesRemaining)
      {
         return new(SecretError.CorruptedData("Decrypted snapshot sections are malformed."));
      }

      var secretsSlice = reader.ReadBytes(secretsLen);
      var keysSlice = reader.ReadBytes(keysLen);

      using var previousKeys = _localKeyRing.ExportBinarySnapshot();
      var restoreKeys = _localKeyRing.RestoreBinarySnapshot(keysSlice);

      if (restoreKeys.Failed)
      {
         return restoreKeys;
      }

      var restoreSecrets = _localVault.RestoreBinarySnapshotDeferred(secretsSlice, notifyObservers, out var pendingEvents);

      if (restoreSecrets.Failed)
      {
         _ = _localKeyRing.RestoreBinarySnapshot(previousKeys.AsSpan());
         return restoreSecrets;
      }

      _seenLifecycleFrameHashes.Clear();

      if (pendingEvents is { Count: > 0 })
      {
         deferredEvents.AddRange(pendingEvents);
      }

      return new();
   }

   private VoidResult<SecretError> ApplyEncryptedRecord(
      in EncryptedBackingRecord record,
      List<SecretChangeEvent> deferredEvents)
   {
      var unsealResult = SecretSyncPayloadCodec.UnsealRow(_sealingKeys, in record);

      if (unsealResult.Failed)
      {
         return new(unsealResult.Error);
      }

      using var plainLease = unsealResult.Success!;

      if (plainLease.Length < 1)
      {
         return new(SecretError.CorruptedData("Decrypted backing record is empty."));
      }

      try
      {
         var reader = new ByteReader(plainLease.AsSpan());
         var kind = (SyncedMutationKind)reader.ReadByte();

         switch (kind)
         {
            case SyncedMutationKind.PutSecret:
            {
               if (record.EntityKind != SyncedEntityKind.Secret)
               {
                  return new(SecretError.AuthenticationFailed("PutSecret record entity kind mismatch."));
               }

               var currentHead = GetLocalSecretHeadVersion(record.TargetName);

               if (record.Version == 0 || currentHead == uint.MaxValue || record.Version != currentHead + 1)
               {
                  return new(SecretError.AuthenticationFailed(
                     $"Synced PutSecret record for '{record.TargetName}' has unexpected version {record.Version.ToString(CultureInfo.InvariantCulture)} (expected {(currentHead + 1).ToString(CultureInfo.InvariantCulture)})."));
               }

               var createdAt = new DateTimeOffset(reader.ReadBigEndian<long>(), TimeSpan.Zero);
               var hasExpiry = reader.ReadByte() != 0;
               DateTimeOffset? expiresAt = hasExpiry ? new DateTimeOffset(reader.ReadBigEndian<long>(), TimeSpan.Zero) : null;
               var maxVersions = reader.ReadBigEndian<int>();
               var tagCount = reader.ReadBigEndian<int>();

               if (tagCount < 0 || tagCount > reader.BytesRemaining / 8)
               {
                  return new(SecretError.CorruptedData("Invalid tag count in PutSecret payload."));
               }

               Dictionary<string, string>? tags = null;

               if (tagCount > 0)
               {
                  tags = new Dictionary<string, string>(tagCount, StringComparer.Ordinal);

                  for (var i = 0; i < tagCount; i++)
                  {
                     var kLen = reader.ReadBigEndian<int>();

                     if (kLen < 0 || kLen > reader.BytesRemaining)
                     {
                        return new(SecretError.CorruptedData("Invalid tag key length in PutSecret payload."));
                     }

                     var k = Encoding.UTF8.GetString(reader.ReadBytes(kLen));
                     var vLen = reader.ReadBigEndian<int>();

                     if (vLen < 0 || vLen > reader.BytesRemaining)
                     {
                        return new(SecretError.CorruptedData("Invalid tag value length in PutSecret payload."));
                     }

                     var v = Encoding.UTF8.GetString(reader.ReadBytes(vLen));
                     tags[k] = v;
                  }
               }

               var valLen = reader.ReadBigEndian<int>();

               if (valLen < 0 || valLen > reader.BytesRemaining)
               {
                  return new(SecretError.CorruptedData("Invalid secret value length in PutSecret payload."));
               }

               var valBytes = reader.ReadBytes(valLen);

               if (reader.BytesRemaining != 0)
               {
                  return new(SecretError.CorruptedData("Unexpected trailing bytes in PutSecret payload."));
               }

               var res = _localVault.SetDeterministicDeferred(
                  record.TargetName,
                  valBytes,
                  createdAt,
                  expiresAt,
                  expectedVersion: record.Version - 1,
                  maxVersions,
                  tags,
                  out var pendingEvent);

               if (pendingEvent.HasValue)
               {
                  deferredEvents.Add(pendingEvent.Value);
               }

               return res.Failed ? new(res.Error) : new();
            }

            case SyncedMutationKind.DeleteSecret:
            {
               if (record.EntityKind != SyncedEntityKind.Secret)
               {
                  return new(SecretError.AuthenticationFailed("DeleteSecret record entity kind mismatch."));
               }

               var deletedAt = new DateTimeOffset(reader.ReadBigEndian<long>(), TimeSpan.Zero);

               if (reader.BytesRemaining != 0)
               {
                  return new(SecretError.CorruptedData("Unexpected trailing bytes in DeleteSecret payload."));
               }

               var frameHash = ComputeFrameReplayHash(record.EncryptedPayload);

               if (!_seenLifecycleFrameHashes.Add(frameHash))
               {
                  return new(SecretError.AuthenticationFailed($"Replayed DeleteSecret frame detected for secret '{record.TargetName}'."));
               }

               if (record.Version > 0 && GetLocalSecretHeadVersion(record.TargetName) != record.Version)
               {
                  return new();
               }

               var res = _localVault.DeleteDeterministicDeferred(record.TargetName, deletedAt, out var pendingEvent);

               if (pendingEvent.HasValue)
               {
                  deferredEvents.Add(pendingEvent.Value);
               }

               return res.Failed && res.Error.Code != SecretErrorCode.NotFound ? res : new();
            }

            case SyncedMutationKind.UndeleteSecret:
            {
               if (record.EntityKind != SyncedEntityKind.Secret)
               {
                  return new(SecretError.AuthenticationFailed("UndeleteSecret record entity kind mismatch."));
               }

               var restoredAt = new DateTimeOffset(reader.ReadBigEndian<long>(), TimeSpan.Zero);

               if (reader.BytesRemaining != 0)
               {
                  return new(SecretError.CorruptedData("Unexpected trailing bytes in UndeleteSecret payload."));
               }

               var frameHash = ComputeFrameReplayHash(record.EncryptedPayload);

               if (!_seenLifecycleFrameHashes.Add(frameHash))
               {
                  return new(SecretError.AuthenticationFailed($"Replayed UndeleteSecret frame detected for secret '{record.TargetName}'."));
               }

               if (record.Version > 0 && GetLocalSecretHeadVersion(record.TargetName) != record.Version)
               {
                  return new();
               }

               var res = _localVault.UndeleteDeterministicDeferred(record.TargetName, restoredAt, out var pendingEvent);

               if (pendingEvent.HasValue)
               {
                  deferredEvents.Add(pendingEvent.Value);
               }

               return res.Failed && res.Error.Code != SecretErrorCode.NotFound ? res : new();
            }

            case SyncedMutationKind.DestroySecret:
            {
               if (record.EntityKind != SyncedEntityKind.Secret)
               {
                  return new(SecretError.AuthenticationFailed("DestroySecret record entity kind mismatch."));
               }

               var hasVersion = reader.ReadByte() != 0;
               var versionVal = reader.ReadBigEndian<uint>();

               if (!hasVersion && versionVal != 0)
               {
                  return new(SecretError.CorruptedData("Malformed version field in DestroySecret payload."));
               }

               uint? targetVersion = hasVersion ? versionVal : null;
               var destroyedAt = new DateTimeOffset(reader.ReadBigEndian<long>(), TimeSpan.Zero);

               if (reader.BytesRemaining != 0)
               {
                  return new(SecretError.CorruptedData("Unexpected trailing bytes in DestroySecret payload."));
               }

               if ((targetVersion ?? 0u) != record.Version)
               {
                  return new(SecretError.AuthenticationFailed("DestroySecret target version does not match record version."));
               }

               var res = _localVault.DestroyDeterministicDeferred(record.TargetName, targetVersion, destroyedAt, out var pendingEvent);

               if (pendingEvent.HasValue)
               {
                  deferredEvents.Add(pendingEvent.Value);
               }

               return res.Failed && res.Error.Code != SecretErrorCode.NotFound ? res : new();
            }

            case SyncedMutationKind.CreateKey:
            {
               if (record.EntityKind != SyncedEntityKind.Key)
               {
                  return new(SecretError.AuthenticationFailed("CreateKey record entity kind mismatch."));
               }

               if (record.Version != 1 || GetLocalKeyHeadVersion(record.TargetName) != 0)
               {
                  return new(SecretError.AuthenticationFailed($"Synced CreateKey record for '{record.TargetName}' has unexpected version {record.Version.ToString(CultureInfo.InvariantCulture)}."));
               }

               var keyAlgorithm = (CipherAlgorithm)reader.ReadByte();
               var purpose = (KeyPurpose)reader.ReadByte();
               var createdAt = new DateTimeOffset(reader.ReadBigEndian<long>(), TimeSpan.Zero);
               var hasExpiry = reader.ReadByte() != 0;
               DateTimeOffset? expiresAt = hasExpiry ? new DateTimeOffset(reader.ReadBigEndian<long>(), TimeSpan.Zero) : null;

               if (reader.BytesRemaining != AeadCipher.KeySizeBytes)
               {
                  return new(SecretError.CorruptedData("Invalid key material length in CreateKey payload."));
               }

               var rawKey = reader.ReadBytes(AeadCipher.KeySizeBytes);
               var res = _localKeyRing.CreateKeyDeterministic(record.TargetName, rawKey, keyAlgorithm, purpose, createdAt, expiresAt);
               return res.Failed ? new(res.Error) : new();
            }

            case SyncedMutationKind.RotateKey:
            {
               if (record.EntityKind != SyncedEntityKind.Key)
               {
                  return new(SecretError.AuthenticationFailed("RotateKey record entity kind mismatch."));
               }

               var currentHead = GetLocalKeyHeadVersion(record.TargetName);

               if (currentHead == 0 || currentHead == uint.MaxValue || record.Version != currentHead + 1)
               {
                  return new(SecretError.AuthenticationFailed(
                     $"Synced RotateKey record for '{record.TargetName}' has unexpected version {record.Version.ToString(CultureInfo.InvariantCulture)} (expected {(currentHead + 1).ToString(CultureInfo.InvariantCulture)})."));
               }

               var hasAlg = reader.ReadByte() != 0;
               CipherAlgorithm? newAlg = hasAlg ? (CipherAlgorithm)reader.ReadByte() : null;
               var createdAt = new DateTimeOffset(reader.ReadBigEndian<long>(), TimeSpan.Zero);
               var hasLifetime = reader.ReadByte() != 0;
               TimeSpan? lifetime = hasLifetime ? new TimeSpan(reader.ReadBigEndian<long>()) : null;

               if (lifetime.HasValue && (lifetime.Value <= TimeSpan.Zero || !TryComputeExpiresAt(createdAt, lifetime, out _)))
               {
                  return new(SecretError.CorruptedData("Invalid or out-of-range key lifetime in RotateKey payload."));
               }

               if (reader.BytesRemaining != AeadCipher.KeySizeBytes)
               {
                  return new(SecretError.CorruptedData("Invalid key material length in RotateKey payload."));
               }

               var rawKey = reader.ReadBytes(AeadCipher.KeySizeBytes);
               var res = _localKeyRing.RotateKeyWithMaterial(record.TargetName, rawKey, newAlg, createdAt, lifetime);
               return res.Failed ? new(res.Error) : new();
            }

            case SyncedMutationKind.RevokeKey:
            {
               if (record.EntityKind != SyncedEntityKind.Key)
               {
                  return new(SecretError.AuthenticationFailed("RevokeKey record entity kind mismatch."));
               }

               var version = reader.ReadBigEndian<uint>();

               if (reader.BytesRemaining != 0)
               {
                  return new(SecretError.CorruptedData("Unexpected trailing bytes in RevokeKey payload."));
               }

               if (version == 0 || version != record.Version)
               {
                  return new(SecretError.AuthenticationFailed("RevokeKey target version does not match record version."));
               }

               var res = _localKeyRing.RevokeKey(record.TargetName, version, allowRevokeActive: true);
               return res.Failed && res.Error.Code != SecretErrorCode.KeyNotFound ? res : new();
            }

            default:
               return new(SecretError.CorruptedData("Unknown synced mutation kind in backing log."));
         }
      }
      catch (ArgumentOutOfRangeException)
      {
         return new(SecretError.CorruptedData("Decrypted backing record payload was truncated or malformed."));
      }
   }

   private bool IsSecretRetainProtected(string secretName, IReadOnlyDictionary<string, string>? incomingTags)
   {
      if (incomingTags is not null
         && incomingTags.TryGetValue(SecretPutOptions.RetainAllVersionsTag, out var flag)
         && string.Equals(flag, "true", StringComparison.OrdinalIgnoreCase))
      {
         return true;
      }

      var versions = _localVault.GetVersions(secretName);

      if (versions.IsSuccess && versions.Success!.Count > 0)
      {
         var latestTags = versions.Success[^1].Tags;

         if (latestTags is not null
            && latestTags.TryGetValue(SecretPutOptions.RetainAllVersionsTag, out var existingFlag)
            && string.Equals(existingFlag, "true", StringComparison.OrdinalIgnoreCase))
         {
            return true;
         }
      }

      return false;
   }

   private uint GetLocalSecretHeadVersion(string secretName)
   {
      var versions = _localVault.GetVersions(secretName);
      return versions.IsSuccess && versions.Success!.Count > 0 ? versions.Success[^1].Version : 0u;
   }

   private uint GetLocalKeyHeadVersion(string keyName)
   {
      var all = _localKeyRing.ListKeys();
      uint maxVersion = 0;

      for (var i = 0; i < all.Count; i++)
      {
         if (string.Equals(all[i].KeyName, keyName, StringComparison.Ordinal) && all[i].Version > maxVersion)
         {
            maxVersion = all[i].Version;
         }
      }

      return maxVersion;
   }

   private bool TryFindLocalKeyVersion(string keyName, uint version, out KeyVersionInfo info)
   {
      var all = _localKeyRing.ListKeys();

      for (var i = 0; i < all.Count; i++)
      {
         if (all[i].Version == version && string.Equals(all[i].KeyName, keyName, StringComparison.Ordinal))
         {
            info = all[i];
            return true;
         }
      }

      info = default;
      return false;
   }

   private static bool TryComputeExpiresAt(DateTimeOffset now, TimeSpan? ttl, out DateTimeOffset? expiresAt)
   {
      if (!ttl.HasValue)
      {
         expiresAt = null;
         return true;
      }

      if (ttl.Value <= TimeSpan.Zero || ttl.Value > DateTimeOffset.MaxValue - now)
      {
         expiresAt = null;
         return false;
      }

      expiresAt = now.Add(ttl.Value);
      return true;
   }

   private static string ComputeFrameReplayHash(byte[] encryptedPayload)
   {
      Span<byte> hash = stackalloc byte[32];
      SHA256.HashData(encryptedPayload, hash);
      return Convert.ToHexString(hash);
   }

   private void EmitAudit(
      SecretAuditAction action,
      string target,
      uint version,
      bool succeeded,
      SecretErrorCode errorCode = SecretErrorCode.None)
   {
      var auditEvent = new SecretAuditEvent(
         _options.TimeProvider.GetUtcNow(),
         action,
         target,
         version,
         succeeded,
         errorCode);

      _options.AuditSink.Record(in auditEvent);
   }

   private static bool ContainsVersion(IReadOnlyList<SecretMetadata> versions, uint version)
   {
      for (var i = 0; i < versions.Count; i++)
      {
         if (versions[i].Version == version)
         {
            return true;
         }
      }

      return false;
   }

   private void ThrowIfDisposed()
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         throw new ObjectDisposedException(nameof(SyncedSecretVault));
      }
   }
}
