using System.Globalization;
using System.Threading.Channels;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Secrets.Audit.Options;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Audit.Sinks;

/// <summary>
/// Non-blocking <see cref="ISecretAuditSink"/> bridging <c>Beskar.Secrets</c> operations into a tamper-evident
/// <see cref="IAuditRecorder"/> pipeline via a bounded FIFO channel with deterministic <see cref="FlushAsync"/>
/// and graceful shutdown draining.
/// </summary>
public sealed class BeskarSecretsAuditSink : ISecretAuditSink, IAsyncDisposable, IDisposable
{
   private const int MinPriorityQueueCapacity = 64;
   private static readonly TimeSpan SynchronousDisposeTimeout = TimeSpan.FromSeconds(5);

   private readonly IAuditRecorder _auditRecorder;
   private readonly string _category;
   private readonly string _scopeType;
   private readonly string _scopeId;
   private readonly string _defaultActorId;
   private readonly bool _auditSuccessfulReads;
   private readonly bool _auditSuccessfulCryptoOperations;
   private readonly AuditSeverity _readSeverity;
   private readonly AuditSeverity _cryptoSeverity;
   private readonly AuditSeverity _mutationSeverity;
   private readonly AuditSeverity _destructiveSeverity;
   private readonly AuditSeverity _guardedOperationSeverity;
   private readonly AuditSeverity _securitySeverity;
   private readonly Func<SecretAuditEvent, string?>? _actorResolver;
   private readonly Func<SecretAuditEvent, string?>? _scopeIdResolver;
   private readonly Func<SecretAuditEvent, string?>? _messageFormatter;
   private readonly Action<Exception>? _onRecorderException;
   private readonly Action<SecretAuditEvent>? _onEventDropped;
   private readonly Channel<AuditWorkItem> _priorityChannel;
   private readonly Channel<AuditWorkItem> _channel;
   private readonly Task _drainTask;
   private long _totalRecorded;
   private long _totalDropped;
   private long _totalFailed;
   private int _disposed;

   /// <summary>Initializes a new <see cref="BeskarSecretsAuditSink"/>.</summary>
   public BeskarSecretsAuditSink(
      IAuditRecorder auditRecorder,
      SecretAuditOptions? options = null)
   {
      ArgumentNullException.ThrowIfNull(auditRecorder);

      var source = options ?? new SecretAuditOptions();
      ArgumentException.ThrowIfNullOrWhiteSpace(source.Category);
      ArgumentException.ThrowIfNullOrWhiteSpace(source.ScopeType);
      ArgumentException.ThrowIfNullOrWhiteSpace(source.ScopeId);
      ArgumentException.ThrowIfNullOrWhiteSpace(source.DefaultActorId);
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(source.MaxQueuedEvents);

      _auditRecorder = auditRecorder;
      _category = source.Category;
      _scopeType = source.ScopeType;
      _scopeId = source.ScopeId;
      _defaultActorId = source.DefaultActorId;
      _auditSuccessfulReads = source.AuditSuccessfulReads;
      _auditSuccessfulCryptoOperations = source.AuditSuccessfulCryptoOperations;
      _readSeverity = source.ReadSeverity;
      _cryptoSeverity = source.CryptoSeverity;
      _mutationSeverity = source.MutationSeverity;
      _destructiveSeverity = source.DestructiveSeverity;
      _guardedOperationSeverity = source.GuardedOperationSeverity;
      _securitySeverity = source.SecuritySeverity;
      _actorResolver = source.ActorResolver;
      _scopeIdResolver = source.ScopeIdResolver;
      _messageFormatter = source.MessageFormatter;
      _onRecorderException = source.OnRecorderException;
      _onEventDropped = source.OnEventDropped;

      _priorityChannel = Channel.CreateBounded<AuditWorkItem>(new BoundedChannelOptions(Math.Max(MinPriorityQueueCapacity, source.MaxQueuedEvents))
      {
         SingleReader = true,
         SingleWriter = false,
         FullMode = BoundedChannelFullMode.Wait
      });

      _channel = Channel.CreateBounded<AuditWorkItem>(new BoundedChannelOptions(source.MaxQueuedEvents)
      {
         SingleReader = true,
         SingleWriter = false,
         FullMode = BoundedChannelFullMode.Wait
      });

      _drainTask = Task.Run(DrainLoopAsync);
   }

   /// <summary>Gets the total number of secret audit events successfully recorded to <see cref="IAuditRecorder"/>.</summary>
   public long TotalRecorded => Volatile.Read(ref _totalRecorded);

   /// <summary>Gets the total number of audit events dropped because the bounded dispatch queue was full.</summary>
   public long TotalDropped => Volatile.Read(ref _totalDropped);

   /// <summary>Gets the total number of audit events that threw while writing to <see cref="IAuditRecorder"/>.</summary>
   public long TotalFailed => Volatile.Read(ref _totalFailed);

   /// <inheritdoc />
   public void Record(in SecretAuditEvent auditEvent)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      if (!ShouldAudit(in auditEvent))
      {
         return;
      }

      string actorId;
      string scopeId;

      try
      {
         actorId = _actorResolver?.Invoke(auditEvent) ?? _defaultActorId;
         scopeId = _scopeIdResolver?.Invoke(auditEvent) ?? _scopeId;
      }
      catch
      {
         actorId = _defaultActorId;
         scopeId = _scopeId;
      }

      if (string.IsNullOrWhiteSpace(actorId))
      {
         actorId = _defaultActorId;
      }

      if (string.IsNullOrWhiteSpace(scopeId))
      {
         scopeId = _scopeId;
      }

      var targetChannel = IsPriorityEvent(in auditEvent) ? _priorityChannel : _channel;

      if (!targetChannel.Writer.TryWrite(new AuditWorkItem(auditEvent, actorId, scopeId, FlushBarrier: null)))
      {
         Interlocked.Increment(ref _totalDropped);

         try
         {
            _onEventDropped?.Invoke(auditEvent);
         }
         catch
         {
            // ignored
         }
      }
   }

   /// <summary>
   /// Waits deterministically until all audit events enqueued prior to this call have been dispatched
   /// to <see cref="IAuditRecorder"/>.
   /// </summary>
   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         await _drainTask.WaitAsync(ct).ConfigureAwait(false);
         return;
      }

      var priorityBarrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var routineBarrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      try
      {
         await _priorityChannel.Writer.WriteAsync(new AuditWorkItem(default, string.Empty, string.Empty, priorityBarrier), ct).ConfigureAwait(false);
         await _channel.Writer.WriteAsync(new AuditWorkItem(default, string.Empty, string.Empty, routineBarrier), ct).ConfigureAwait(false);
      }
      catch (ChannelClosedException)
      {
         await _drainTask.WaitAsync(ct).ConfigureAwait(false);
         return;
      }

      await priorityBarrier.Task.WaitAsync(ct).ConfigureAwait(false);
      await routineBarrier.Task.WaitAsync(ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         await _drainTask.ConfigureAwait(false);
         return;
      }

      _priorityChannel.Writer.TryComplete();
      _channel.Writer.TryComplete();
      await _drainTask.ConfigureAwait(false);
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) == 0)
      {
         _priorityChannel.Writer.TryComplete();
         _channel.Writer.TryComplete();
      }

      _drainTask.Wait(SynchronousDisposeTimeout);
   }

   private static bool IsPriorityEvent(in SecretAuditEvent auditEvent)
      => !auditEvent.Succeeded
         || auditEvent.Action is SecretAuditAction.AccessDenied
            or SecretAuditAction.UnsealFailed
            or SecretAuditAction.OperationGuarded
            or SecretAuditAction.SecretDestroyed
            or SecretAuditAction.KeyRevoked
            or SecretAuditAction.VaultMasterKeyRotated
            or SecretAuditAction.ClusterKeyRotated;

   private bool ShouldAudit(in SecretAuditEvent auditEvent)
   {
      if (!auditEvent.Succeeded)
      {
         return true;
      }

      if (!_auditSuccessfulReads && auditEvent.Action == SecretAuditAction.SecretRead)
      {
         return false;
      }

      if (!_auditSuccessfulCryptoOperations
         && auditEvent.Action is SecretAuditAction.EnvelopeEncrypted
            or SecretAuditAction.EnvelopeDecrypted
            or SecretAuditAction.EnvelopeRewrapped)
      {
         return false;
      }

      return true;
   }

   private async Task DrainLoopAsync()
   {
      var priorityOpen = true;
      var routineOpen = true;
      Task<bool>? waitPriority = null;
      Task<bool>? waitRoutine = null;

      while (priorityOpen || routineOpen)
      {
         var processed = false;

         while (priorityOpen && _priorityChannel.Reader.TryRead(out var priorityItem))
         {
            processed = true;
            await ProcessItemAsync(priorityItem).ConfigureAwait(false);
         }

         if (routineOpen && _channel.Reader.TryRead(out var routineItem))
         {
            processed = true;
            await ProcessItemAsync(routineItem).ConfigureAwait(false);
         }

         if (processed)
         {
            continue;
         }

         if (waitPriority is { IsCompleted: true })
         {
            if (waitPriority.IsCompletedSuccessfully && !waitPriority.Result)
            {
               priorityOpen = false;
            }

            waitPriority = null;
         }

         if (waitRoutine is { IsCompleted: true })
         {
            if (waitRoutine.IsCompletedSuccessfully && !waitRoutine.Result)
            {
               routineOpen = false;
            }

            waitRoutine = null;
         }

         if (!priorityOpen && !routineOpen)
         {
            break;
         }

         if (priorityOpen && routineOpen)
         {
            waitPriority ??= _priorityChannel.Reader.WaitToReadAsync(CancellationToken.None).AsTask();
            waitRoutine ??= _channel.Reader.WaitToReadAsync(CancellationToken.None).AsTask();

            await Task.WhenAny(waitPriority, waitRoutine).ConfigureAwait(false);

            if (waitPriority.IsCompleted)
            {
               if (waitPriority.IsCompletedSuccessfully && !waitPriority.Result)
               {
                  priorityOpen = false;
               }

               waitPriority = null;
            }

            if (waitRoutine.IsCompleted)
            {
               if (waitRoutine.IsCompletedSuccessfully && !waitRoutine.Result)
               {
                  routineOpen = false;
               }

               waitRoutine = null;
            }
         }
         else if (priorityOpen)
         {
            if (waitPriority is not null)
            {
               priorityOpen = await waitPriority.ConfigureAwait(false);
               waitPriority = null;
            }
            else
            {
               priorityOpen = await _priorityChannel.Reader.WaitToReadAsync(CancellationToken.None).ConfigureAwait(false);
            }
         }
         else
         {
            if (waitRoutine is not null)
            {
               routineOpen = await waitRoutine.ConfigureAwait(false);
               waitRoutine = null;
            }
            else
            {
               routineOpen = await _channel.Reader.WaitToReadAsync(CancellationToken.None).ConfigureAwait(false);
            }
         }
      }
   }

   private async ValueTask ProcessItemAsync(AuditWorkItem item)
   {
      if (item.FlushBarrier is not null)
      {
         item.FlushBarrier.TrySetResult();
         return;
      }

      await DispatchSingleAsync(item).ConfigureAwait(false);
   }

   private async ValueTask DispatchSingleAsync(AuditWorkItem item)
   {
      try
      {
         var evt = item.Event;
         var (eventCode, severity, defaultMessage) = ClassifyEvent(in evt);
         var message = _messageFormatter?.Invoke(evt) ?? defaultMessage;

         await _auditRecorder.RecordRawAsync(
            eventCode: eventCode,
            scopeType: _scopeType,
            scopeId: item.ScopeId,
            actorId: item.ActorId,
            targetId: evt.Target,
            fields: (ref AuditExtraFieldsWriter fields) => WriteFields(ref fields, in evt),
            message: message,
            severity: severity,
            category: _category,
            ct: CancellationToken.None).ConfigureAwait(false);

         Interlocked.Increment(ref _totalRecorded);
      }
      catch (Exception ex)
      {
         Interlocked.Increment(ref _totalFailed);

         try
         {
            _onRecorderException?.Invoke(ex);
         }
         catch
         {
            // ignored
         }
      }
   }

   private (string EventCode, AuditSeverity Severity, string Message) ClassifyEvent(in SecretAuditEvent evt)
   {
      var versionText = evt.Version.ToString(CultureInfo.InvariantCulture);

      if (!evt.Succeeded)
      {
         var failureSeverity = ClassifyFailureSeverity(in evt);
         var errorName = evt.ErrorCode.ToFastString();

         return evt.Action switch
         {
            SecretAuditAction.AccessDenied => (
               "secret.access_denied",
               _securitySeverity,
               $"Access denied for '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.UnsealFailed => (
               "vault.unseal.failed",
               _securitySeverity,
               $"Vault unseal failed for '{evt.Target}' ({errorName})."),

            SecretAuditAction.OperationGuarded => (
               "secret.operation_guarded",
               _guardedOperationSeverity,
               $"Safety guard blocked operation on '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.SecretRead => (
               "secret.read.failed",
               failureSeverity,
               $"Failed to read secret '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.SecretWritten => (
               "secret.write.failed",
               failureSeverity,
               $"Failed to write secret '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.SecretDeleted => (
               "secret.delete.failed",
               failureSeverity,
               $"Failed to delete secret '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.SecretUndeleted => (
               "secret.undelete.failed",
               failureSeverity,
               $"Failed to undelete secret '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.SecretDestroyed => (
               "secret.destroy.failed",
               failureSeverity,
               $"Failed to destroy secret '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.KeyCreated => (
               "key.create.failed",
               failureSeverity,
               $"Failed to create key '{evt.Target}' ({errorName})."),

            SecretAuditAction.KeyRotated => (
               "key.rotate.failed",
               failureSeverity,
               $"Failed to rotate key '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.KeyRevoked => (
               "key.revoke.failed",
               failureSeverity,
               $"Failed to revoke key '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.VaultUnsealed => (
               "vault.unseal.failed",
               _securitySeverity,
               $"Failed to unseal vault '{evt.Target}' ({errorName})."),

            SecretAuditAction.VaultSealed => (
               "vault.seal.failed",
               failureSeverity,
               $"Failed to seal vault '{evt.Target}' ({errorName})."),

            SecretAuditAction.VaultMasterKeyRotated => (
               "vault.master_key.rotate_failed",
               _securitySeverity,
               $"Failed to rotate master key for '{evt.Target}' ({errorName})."),

            SecretAuditAction.EnvelopeEncrypted => (
               "envelope.encrypt.failed",
               failureSeverity,
               $"Envelope encryption failed under key '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.EnvelopeDecrypted => (
               "envelope.decrypt.failed",
               failureSeverity,
               $"Envelope decryption failed under key '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.EnvelopeRewrapped => (
               "envelope.rewrap.failed",
               failureSeverity,
               $"Envelope rewrap failed under key '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.ClusterKeyRotated => (
               "cluster.sealing_epoch.rotate_failed",
               _securitySeverity,
               $"Cluster sealing epoch operation failed for '{evt.Target}' (epoch {versionText}, {errorName})."),

            SecretAuditAction.VaultCompacted => (
               "cluster.vault.compact_failed",
               failureSeverity,
               $"Cluster vault compaction failed for '{evt.Target}' (rev {versionText}, {errorName})."),

            _ => (
               "secret.operation.failed",
               failureSeverity,
               $"Secret operation '{evt.Action.ToFastString()}' failed on '{evt.Target}' ({errorName}).")
         };
      }

      return evt.Action switch
      {
         SecretAuditAction.SecretRead => (
            "secret.read",
            _readSeverity,
            $"Read secret '{evt.Target}' (v{versionText})."),

         SecretAuditAction.SecretWritten => (
            "secret.written",
            _mutationSeverity,
            $"Wrote secret '{evt.Target}' (v{versionText})."),

         SecretAuditAction.SecretDeleted => (
            "secret.deleted",
            AuditSeverity.Warning,
            $"Soft-deleted secret '{evt.Target}' (v{versionText})."),

         SecretAuditAction.SecretUndeleted => (
            "secret.undeleted",
            _mutationSeverity,
            $"Restored secret '{evt.Target}' (v{versionText})."),

         SecretAuditAction.SecretDestroyed => (
            "secret.destroyed",
            _destructiveSeverity,
            $"Permanently destroyed secret '{evt.Target}' (v{versionText})."),

         SecretAuditAction.KeyCreated => (
            "key.created",
            _mutationSeverity,
            $"Created key '{evt.Target}' (v{versionText})."),

         SecretAuditAction.KeyRotated => (
            "key.rotated",
            _mutationSeverity,
            $"Rotated key '{evt.Target}' to v{versionText}."),

         SecretAuditAction.KeyRevoked => (
            "key.revoked",
            _destructiveSeverity,
            $"Revoked key '{evt.Target}' (v{versionText})."),

         SecretAuditAction.VaultUnsealed => (
            "vault.unsealed",
            _mutationSeverity,
            $"Unsealed vault '{evt.Target}' (gen {versionText})."),

         SecretAuditAction.VaultSealed => (
            "vault.sealed",
            _mutationSeverity,
            $"Sealed vault '{evt.Target}' (gen {versionText})."),

         SecretAuditAction.VaultMasterKeyRotated => (
            "vault.master_key.rotated",
            _destructiveSeverity,
            $"Rotated vault master key for '{evt.Target}' (gen {versionText})."),

         SecretAuditAction.EnvelopeEncrypted => (
            "envelope.encrypted",
            _cryptoSeverity,
            $"Encrypted envelope with key '{evt.Target}' (v{versionText})."),

         SecretAuditAction.EnvelopeDecrypted => (
            "envelope.decrypted",
            _cryptoSeverity,
            $"Decrypted envelope with key '{evt.Target}' (v{versionText})."),

         SecretAuditAction.EnvelopeRewrapped => (
            "envelope.rewrapped",
            AuditSeverity.Info,
            $"Rewrapped envelope DEK to key '{evt.Target}' (v{versionText})."),

         SecretAuditAction.ClusterKeyRotated => (
            "cluster.sealing_epoch.rotated",
            _destructiveSeverity,
            $"Updated cluster sealing epoch on '{evt.Target}' (epoch {versionText})."),

         SecretAuditAction.VaultCompacted => (
            "cluster.vault.compacted",
            _mutationSeverity,
            $"Compacted cluster vault '{evt.Target}' at revision {versionText}."),

         SecretAuditAction.AccessDenied => (
            "secret.access_denied",
            _securitySeverity,
            $"Access denied for '{evt.Target}' (v{versionText})."),

         SecretAuditAction.OperationGuarded => (
            "secret.operation_guarded",
            _guardedOperationSeverity,
            $"Safety guard triggered on '{evt.Target}' (v{versionText})."),

         SecretAuditAction.UnsealFailed => (
            "vault.unseal.failed",
            _securitySeverity,
            $"Vault unseal failed for '{evt.Target}'."),

         _ => (
            "secret.operation",
            AuditSeverity.Info,
            $"Executed secret operation '{evt.Action.ToFastString()}' on '{evt.Target}' (v{versionText}).")
      };
   }

   private AuditSeverity ClassifyFailureSeverity(in SecretAuditEvent evt)
      => evt.ErrorCode switch
      {
         SecretErrorCode.AccessDenied
            or SecretErrorCode.AuthenticationFailed
            or SecretErrorCode.InvalidUnsealKey
            or SecretErrorCode.VaultLockedOut
            or SecretErrorCode.RollbackDetected => _securitySeverity,

         SecretErrorCode.OperationGuarded => _guardedOperationSeverity,

         _ => AuditSeverity.Warning
      };

   private static void WriteFields(ref AuditExtraFieldsWriter fields, in SecretAuditEvent evt)
   {
      fields.Add("action", evt.Action.ToFastString());
      fields.Add("target", evt.Target);
      fields.Add("version", (ulong)evt.Version);
      fields.Add("succeeded", evt.Succeeded);
      fields.Add("occurredAtUtc", evt.Timestamp);

      if (evt.ErrorCode != SecretErrorCode.None)
      {
         fields.Add("errorCode", evt.ErrorCode.ToFastString());
      }
   }
}
