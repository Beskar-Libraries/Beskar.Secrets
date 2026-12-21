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
   private readonly IAuditRecorder _auditRecorder;
   private readonly SecretAuditOptions _options;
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

      _options = options ?? new SecretAuditOptions();
      ArgumentException.ThrowIfNullOrWhiteSpace(_options.Category);
      ArgumentException.ThrowIfNullOrWhiteSpace(_options.ScopeType);
      ArgumentException.ThrowIfNullOrWhiteSpace(_options.ScopeId);
      ArgumentException.ThrowIfNullOrWhiteSpace(_options.DefaultActorId);
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(_options.MaxQueuedEvents);

      _auditRecorder = auditRecorder;
      _channel = Channel.CreateBounded<AuditWorkItem>(new BoundedChannelOptions(_options.MaxQueuedEvents)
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
         actorId = _options.ActorResolver?.Invoke(auditEvent) ?? _options.DefaultActorId;
         scopeId = _options.ScopeIdResolver?.Invoke(auditEvent) ?? _options.ScopeId;
      }
      catch
      {
         actorId = _options.DefaultActorId;
         scopeId = _options.ScopeId;
      }

      if (string.IsNullOrWhiteSpace(actorId))
      {
         actorId = _options.DefaultActorId;
      }

      if (string.IsNullOrWhiteSpace(scopeId))
      {
         scopeId = _options.ScopeId;
      }

      if (!_channel.Writer.TryWrite(new AuditWorkItem(auditEvent, actorId, scopeId, FlushBarrier: null)))
      {
         Interlocked.Increment(ref _totalDropped);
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

      var barrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var item = new AuditWorkItem(default, string.Empty, string.Empty, barrier);

      try
      {
         await _channel.Writer.WriteAsync(item, ct).ConfigureAwait(false);
      }
      catch (ChannelClosedException)
      {
         await _drainTask.WaitAsync(ct).ConfigureAwait(false);
         return;
      }

      await barrier.Task.WaitAsync(ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         await _drainTask.ConfigureAwait(false);
         return;
      }

      _channel.Writer.TryComplete();
      await _drainTask.ConfigureAwait(false);
   }

   /// <inheritdoc />
   public void Dispose()
      => DisposeAsync().AsTask().GetAwaiter().GetResult();

   private bool ShouldAudit(in SecretAuditEvent auditEvent)
   {
      if (!auditEvent.Succeeded)
      {
         return true;
      }

      if (!_options.AuditSuccessfulReads && auditEvent.Action == SecretAuditAction.SecretRead)
      {
         return false;
      }

      if (!_options.AuditSuccessfulCryptoOperations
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
      await foreach (var item in _channel.Reader.ReadAllAsync(CancellationToken.None).ConfigureAwait(false))
      {
         if (item.FlushBarrier is not null)
         {
            item.FlushBarrier.TrySetResult();
            continue;
         }

         await DispatchSingleAsync(item).ConfigureAwait(false);
      }
   }

   private async ValueTask DispatchSingleAsync(AuditWorkItem item)
   {
      try
      {
         var evt = item.Event;
         var (eventCode, severity, defaultMessage) = ClassifyEvent(in evt);
         var message = _options.MessageFormatter?.Invoke(evt) ?? defaultMessage;

         await _auditRecorder.RecordRawAsync(
            eventCode: eventCode,
            scopeType: _options.ScopeType,
            scopeId: item.ScopeId,
            actorId: item.ActorId,
            targetId: evt.Target,
            fields: (ref AuditExtraFieldsWriter fields) => WriteFields(ref fields, in evt),
            message: message,
            severity: severity,
            category: _options.Category,
            ct: CancellationToken.None).ConfigureAwait(false);

         Interlocked.Increment(ref _totalRecorded);
      }
      catch (Exception ex)
      {
         Interlocked.Increment(ref _totalFailed);

         try
         {
            _options.OnRecorderException?.Invoke(ex);
         }
         catch
         {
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
               _options.SecuritySeverity,
               $"Access denied for '{evt.Target}' (v{versionText}, {errorName})."),

            SecretAuditAction.UnsealFailed => (
               "vault.unseal.failed",
               _options.SecuritySeverity,
               $"Vault unseal failed for '{evt.Target}' ({errorName})."),

            SecretAuditAction.OperationGuarded => (
               "secret.operation_guarded",
               _options.GuardedOperationSeverity,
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
               _options.SecuritySeverity,
               $"Failed to unseal vault '{evt.Target}' ({errorName})."),

            SecretAuditAction.VaultSealed => (
               "vault.seal.failed",
               failureSeverity,
               $"Failed to seal vault '{evt.Target}' ({errorName})."),

            SecretAuditAction.VaultMasterKeyRotated => (
               "vault.master_key.rotate_failed",
               _options.SecuritySeverity,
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
               _options.SecuritySeverity,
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
            _options.ReadSeverity,
            $"Read secret '{evt.Target}' (v{versionText})."),

         SecretAuditAction.SecretWritten => (
            "secret.written",
            _options.MutationSeverity,
            $"Wrote secret '{evt.Target}' (v{versionText})."),

         SecretAuditAction.SecretDeleted => (
            "secret.deleted",
            AuditSeverity.Warning,
            $"Soft-deleted secret '{evt.Target}' (v{versionText})."),

         SecretAuditAction.SecretUndeleted => (
            "secret.undeleted",
            _options.MutationSeverity,
            $"Restored secret '{evt.Target}' (v{versionText})."),

         SecretAuditAction.SecretDestroyed => (
            "secret.destroyed",
            _options.DestructiveSeverity,
            $"Permanently destroyed secret '{evt.Target}' (v{versionText})."),

         SecretAuditAction.KeyCreated => (
            "key.created",
            _options.MutationSeverity,
            $"Created key '{evt.Target}' (v{versionText})."),

         SecretAuditAction.KeyRotated => (
            "key.rotated",
            _options.MutationSeverity,
            $"Rotated key '{evt.Target}' to v{versionText}."),

         SecretAuditAction.KeyRevoked => (
            "key.revoked",
            _options.DestructiveSeverity,
            $"Revoked key '{evt.Target}' (v{versionText})."),

         SecretAuditAction.VaultUnsealed => (
            "vault.unsealed",
            _options.MutationSeverity,
            $"Unsealed vault '{evt.Target}' (gen {versionText})."),

         SecretAuditAction.VaultSealed => (
            "vault.sealed",
            _options.MutationSeverity,
            $"Sealed vault '{evt.Target}' (gen {versionText})."),

         SecretAuditAction.VaultMasterKeyRotated => (
            "vault.master_key.rotated",
            _options.DestructiveSeverity,
            $"Rotated vault master key for '{evt.Target}' (gen {versionText})."),

         SecretAuditAction.EnvelopeEncrypted => (
            "envelope.encrypted",
            _options.CryptoSeverity,
            $"Encrypted envelope with key '{evt.Target}' (v{versionText})."),

         SecretAuditAction.EnvelopeDecrypted => (
            "envelope.decrypted",
            _options.CryptoSeverity,
            $"Decrypted envelope with key '{evt.Target}' (v{versionText})."),

         SecretAuditAction.EnvelopeRewrapped => (
            "envelope.rewrapped",
            AuditSeverity.Info,
            $"Rewrapped envelope DEK to key '{evt.Target}' (v{versionText})."),

         SecretAuditAction.ClusterKeyRotated => (
            "cluster.sealing_epoch.rotated",
            _options.DestructiveSeverity,
            $"Updated cluster sealing epoch on '{evt.Target}' (epoch {versionText})."),

         SecretAuditAction.VaultCompacted => (
            "cluster.vault.compacted",
            _options.MutationSeverity,
            $"Compacted cluster vault '{evt.Target}' at revision {versionText}."),

         SecretAuditAction.AccessDenied => (
            "secret.access_denied",
            _options.SecuritySeverity,
            $"Access denied for '{evt.Target}' (v{versionText})."),

         SecretAuditAction.OperationGuarded => (
            "secret.operation_guarded",
            _options.GuardedOperationSeverity,
            $"Safety guard triggered on '{evt.Target}' (v{versionText})."),

         SecretAuditAction.UnsealFailed => (
            "vault.unseal.failed",
            _options.SecuritySeverity,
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
            or SecretErrorCode.RollbackDetected => _options.SecuritySeverity,

         SecretErrorCode.OperationGuarded => _options.GuardedOperationSeverity,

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
