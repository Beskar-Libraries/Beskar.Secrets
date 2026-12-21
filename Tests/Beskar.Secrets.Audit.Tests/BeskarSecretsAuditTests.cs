using System.Reflection;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Secrets.Audit.Extensions;
using Beskar.Secrets.Audit.Options;
using Beskar.Secrets.Audit.Sinks;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Extensions;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Audit.Tests;

public sealed class BeskarSecretsAuditTests
{
   [Test]
   public async Task AuditSinkCapturesAsyncLocalActorAndScopeSynchronouslyLeaksZeroSecretsAndVerifiesLongHashChain()
   {
      var ambientActor = new AsyncLocal<string?>();
      var ambientTenant = new AsyncLocal<string?>();

      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
         .AddInMemorySink();

      services.AddBeskarSecretsAudit(o =>
      {
         o.ScopeId = "fallback-scope";
         o.DefaultActorId = "fallback-actor";
         o.ActorResolver = _ => ambientActor.Value;
         o.ScopeIdResolver = _ => ambientTenant.Value;
      });

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var secretAuditSink = provider.GetRequiredService<ISecretAuditSink>();
      var auditBridge = provider.GetRequiredService<BeskarSecretsAuditSink>();
      var memorySink = provider.GetRequiredService<InMemoryAuditSink>();

      using var vault = new InMemorySecretVault(auditSink: secretAuditSink);
      using var keyRing = new InMemoryKeyRing(auditSink: secretAuditSink);
      var protector = new EnvelopeProtector(keyRing, auditSink: secretAuditSink);

      ambientActor.Value = "deploy-bot";
      ambientTenant.Value = "tenant-alpha";

      for (var i = 0; i < 25; i++)
      {
         await vault.SetUtf8Async($"billing/secret-{i}", $"TOP_SECRET_VALUE_{i}_NEVER_LOG");
      }

      keyRing.CreateKey("pii");

      ambientActor.Value = "billing-api";
      for (var i = 0; i < 25; i++)
      {
         using var entry = (await vault.GetAsync($"billing/secret-{i}")).Success!;
         var env = protector.EncryptToArray("pii", entry.Lease.AsSpan()).Success!;
         using var dec = protector.DecryptToLease(env).Success!;
         _ = dec.Length;
      }

      ambientActor.Value = "   ";
      ambientTenant.Value = null;
      await vault.DestroyAsync("billing/secret-0");

      await auditBridge.FlushAsync();

      var records = memorySink.Snapshot();
      await Assert.That(records.Count).IsEqualTo(102);
      await Assert.That(auditBridge.TotalRecorded).IsEqualTo(102L);
      await Assert.That(auditBridge.TotalDropped).IsEqualTo(0L);
      await Assert.That(auditBridge.TotalFailed).IsEqualTo(0L);

      var destroyRec = records.Single(static r => r.EventCode == "secret.destroyed");
      await Assert.That(destroyRec.ActorId).IsEqualTo("fallback-actor");
      await Assert.That(destroyRec.ScopeId).IsEqualTo("fallback-scope");
      await Assert.That(destroyRec.Severity).IsEqualTo(AuditSeverity.Critical);

      for (var i = 0; i < records.Count; i++)
      {
         await Assert.That(records[i].Message?.Contains("TOP_SECRET_VALUE_", StringComparison.Ordinal) ?? false).IsFalse();
      }

      var tenantRecords = records.Where(static r => r.ScopeId == "tenant-alpha").OrderBy(static r => r.ScopeSequence.Value).ToList();
      var verification = await AuditChainVerifier.VerifyAsync(ToAsyncEnumerable(tenantRecords));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(101L);
   }

   [Test]
   [Arguments(true)]
   [Arguments(false)]
   public async Task AuditDiRegistrationWorksInEitherOrderAndPassesStrictScopeValidation(bool registerAuditFirst)
   {
      using var vault = new InMemorySecretVault();
      using var keyRing = new InMemoryKeyRing();
      keyRing.CreateKey("k1");

      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();

      if (registerAuditFirst)
      {
         services.AddBeskarSecretsAudit();
         services.AddBeskarSecrets(vault, keyRing);
      }
      else
      {
         services.AddBeskarSecrets(vault, keyRing);
         services.AddBeskarSecretsAudit();
      }

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var resolvedSink = provider.GetRequiredService<ISecretAuditSink>();
      var bridge = provider.GetRequiredService<BeskarSecretsAuditSink>();
      var memorySink = provider.GetRequiredService<InMemoryAuditSink>();
      var protector = provider.GetRequiredService<EnvelopeProtector>();

      await Assert.That(ReferenceEquals(resolvedSink, bridge)).IsTrue();
      _ = protector.EncryptToArray("k1", "ok"u8);

      await bridge.FlushAsync();
      await Assert.That(memorySink.Snapshot().Count).IsEqualTo(1);
   }

   [Test]
   public async Task AuditSinkValidatesOptionsSurvivesThrowingResolversAndRecordersAndHandlesBackpressure()
   {
      var stubRecorder = new ControllableAuditRecorder();

      await Assert.That(() => new BeskarSecretsAuditSink(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new BeskarSecretsAuditSink(stubRecorder, new SecretAuditOptions { Category = "" })).Throws<ArgumentException>();
      await Assert.That(() => new BeskarSecretsAuditSink(stubRecorder, new SecretAuditOptions { ScopeType = " " })).Throws<ArgumentException>();
      await Assert.That(() => new BeskarSecretsAuditSink(stubRecorder, new SecretAuditOptions { ScopeId = "" })).Throws<ArgumentException>();
      await Assert.That(() => new BeskarSecretsAuditSink(stubRecorder, new SecretAuditOptions { DefaultActorId = "" })).Throws<ArgumentException>();
      await Assert.That(() => new BeskarSecretsAuditSink(stubRecorder, new SecretAuditOptions { MaxQueuedEvents = 0 })).Throws<ArgumentOutOfRangeException>();

      var caughtExceptions = 0;

      await using var sink = new BeskarSecretsAuditSink(stubRecorder, new SecretAuditOptions
      {
         MaxQueuedEvents = 4,
         ActorResolver = _ => throw new InvalidOperationException("resolver crashed"),
         ScopeIdResolver = _ => throw new InvalidOperationException("scope crashed"),
         MessageFormatter = evt => $"custom:{evt.Target}",
         OnRecorderException = _ =>
         {
            Interlocked.Increment(ref caughtExceptions);
            throw new InvalidOperationException("callback also threw");
         }
      });

      stubRecorder.FailNextWrites = 2;

      for (var i = 0; i < 4; i++)
      {
         var evt = new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.SecretWritten, $"s/{i}", (uint)(i + 1), Succeeded: true);
         sink.Record(in evt);
      }

      await sink.FlushAsync();

      await Assert.That(sink.TotalFailed).IsEqualTo(2L);
      await Assert.That(sink.TotalRecorded).IsEqualTo(2L);
      await Assert.That(Volatile.Read(ref caughtExceptions)).IsEqualTo(2);
      await Assert.That(stubRecorder.LastActorId).IsEqualTo("system");
      await Assert.That(stubRecorder.LastScopeId).IsEqualTo("default");
      await Assert.That(stubRecorder.LastMessage).IsEqualTo("custom:s/3");

      var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      stubRecorder.BlockGate = gate;

      for (var i = 0; i < 30; i++)
      {
         var evt = new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.SecretWritten, $"burst/{i}", 1, Succeeded: true);
         sink.Record(in evt);
      }

      gate.SetResult();
      await sink.FlushAsync();
      await Assert.That(sink.TotalDropped).IsGreaterThan(0L);

      await sink.DisposeAsync();
      await sink.DisposeAsync();
      await sink.FlushAsync();

      var postDisposeEvt = new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.SecretWritten, "ignored", 1, Succeeded: true);
      var before = sink.TotalRecorded;
      sink.Record(in postDisposeEvt);
      await Assert.That(sink.TotalRecorded).IsEqualTo(before);
   }

   [Test]
   public async Task AuditSinkPreservesSecurityAndDestructiveEventsUnderRoutineBackpressureAndSnapshotsOptions()
   {
      var recorder = new RecordingControllableAuditRecorder();
      var options = new SecretAuditOptions
      {
         Category = "ImmutableSecrets",
         ScopeType = "vault",
         ScopeId = "prod-vault",
         DefaultActorId = "service-a",
         MaxQueuedEvents = 4
      };

      await using var sink = new BeskarSecretsAuditSink(recorder, options);

      options.Category = null!;
      options.ScopeType = null!;
      options.ScopeId = null!;
      options.DefaultActorId = null!;
      options.AuditSuccessfulReads = false;

      var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      recorder.BlockGate = gate;

      for (var i = 0; i < 40; i++)
      {
         var routine = new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.SecretRead, $"routine/{i}", 1, Succeeded: true);
         sink.Record(in routine);
      }

      var denied = new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.AccessDenied, "payments/root", 0, Succeeded: false, SecretErrorCode.AccessDenied);
      var unsealFail = new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.UnsealFailed, "vault.bskv", 0, Succeeded: false, SecretErrorCode.InvalidUnsealKey);
      var destroyed = new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.SecretDestroyed, "payments/root", 1, Succeeded: true);
      var revoked = new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.KeyRevoked, "master-kek", 1, Succeeded: true);

      sink.Record(in denied);
      sink.Record(in unsealFail);
      sink.Record(in destroyed);
      sink.Record(in revoked);

      gate.SetResult();
      await sink.FlushAsync();

      await Assert.That(sink.TotalDropped).IsGreaterThan(0L);
      await Assert.That(sink.TotalFailed).IsEqualTo(0L);

      var codes = recorder.RecordedEventCodes;
      await Assert.That(codes.Contains("secret.access_denied")).IsTrue();
      await Assert.That(codes.Contains("vault.unseal.failed")).IsTrue();
      await Assert.That(codes.Contains("secret.destroyed")).IsTrue();
      await Assert.That(codes.Contains("key.revoked")).IsTrue();
      await Assert.That(recorder.RecordedCategories.All(static c => c == "ImmutableSecrets")).IsTrue();
      await Assert.That(recorder.RecordedActors.All(static a => a == "service-a")).IsTrue();
   }

   [Test]
   public async Task AuditSinkDoesNotLeakPriorityChannelWaitersUnderSpacedRoutineTraffic()
   {
      var recorder = new RecordingControllableAuditRecorder();
      await using var sink = new BeskarSecretsAuditSink(recorder, new SecretAuditOptions
      {
         AuditSuccessfulReads = true,
         MaxQueuedEvents = 128
      });

      var routineChannelField = typeof(BeskarSecretsAuditSink).GetField("_channel", BindingFlags.Instance | BindingFlags.NonPublic)!;
      var priorityChannelField = typeof(BeskarSecretsAuditSink).GetField("_priorityChannel", BindingFlags.Instance | BindingFlags.NonPublic)!;
      var priorityChannel = priorityChannelField.GetValue(sink)!;
      var routineChannel = routineChannelField.GetValue(sink)!;
      var waitingReadersField = priorityChannel.GetType().GetField("_waitingReadersHead", BindingFlags.Instance | BindingFlags.NonPublic);

      for (var i = 0; i < 60; i++)
      {
         var evt = new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.SecretRead, $"item/{i}", 1, Succeeded: true);
         sink.Record(in evt);

         var spinUntil = Environment.TickCount64 + 2_000;

         while (sink.TotalRecorded < i + 1 && Environment.TickCount64 < spinUntil)
         {
            await Task.Yield();
         }
      }

      await Assert.That(sink.TotalRecorded).IsEqualTo(60L);
      await Assert.That(routineChannel).IsNotNull();

      if (waitingReadersField is not null)
      {
         var head = waitingReadersField.GetValue(priorityChannel);
         var count = 0;
         var current = head;
         var nextField = head?.GetType().GetField("Next", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);

         while (current is not null && count < 100)
         {
            count++;
            current = nextField?.GetValue(current);

            if (ReferenceEquals(current, head))
            {
               break;
            }
         }

         await Assert.That(count).IsLessThanOrEqualTo(1);
      }

      await sink.FlushAsync();
   }

   private sealed class RecordingControllableAuditRecorder : IAuditRecorder
   {
      private readonly Lock _gate = new();
      private readonly List<string> _eventCodes = [];
      private readonly List<string?> _categories = [];
      private readonly List<string?> _actors = [];

      public TaskCompletionSource? BlockGate;

      public IReadOnlyList<string> RecordedEventCodes
      {
         get
         {
            lock (_gate)
            {
               return [.. _eventCodes];
            }
         }
      }

      public IReadOnlyList<string?> RecordedCategories
      {
         get
         {
            lock (_gate)
            {
               return [.. _categories];
            }
         }
      }

      public IReadOnlyList<string?> RecordedActors
      {
         get
         {
            lock (_gate)
            {
               return [.. _actors];
            }
         }
      }

      public ValueTask<AuditRecord> RecordAsync<TEvent>(
         in TEvent auditEvent,
         AuditExtraFieldsAction? extraFields = null,
         AuditSeverity? severityOverride = null,
         CancellationToken ct = default)
         where TEvent : IAuditEvent<TEvent>
         => throw new NotSupportedException();

      public ValueTask<AuditRecord?> RecordDiffAsync<TDiff>(
         string? scopeType,
         string? scopeId,
         string? actorId,
         string? targetId,
         in TDiff before,
         in TDiff after,
         AuditExtraFieldsAction? extraFields = null,
         string? message = null,
         bool recordWhenUnchanged = false,
         string? subjectId = null,
         CancellationToken ct = default)
         where TDiff : IAuditDiffable<TDiff>
         => throw new NotSupportedException();

      public async ValueTask<AuditRecord> RecordRawAsync(
         string eventCode,
         string? scopeType = null,
         string? scopeId = null,
         string? actorId = null,
         string? targetId = null,
         AuditExtraFieldsAction? fields = null,
         string? message = null,
         AuditSeverity severity = AuditSeverity.Info,
         string? category = null,
         CancellationToken ct = default)
      {
         var gate = BlockGate;

         if (gate is not null)
         {
            await gate.Task.ConfigureAwait(false);
         }

         lock (_gate)
         {
            _eventCodes.Add(eventCode);
            _categories.Add(category);
            _actors.Add(actorId);
         }

         return default!;
      }

      public IAuditOperationScope BeginOperation(
         string operationName,
         string? scopeType = null,
         string? scopeId = null,
         string? actorId = null,
         string? targetId = null,
         string? category = null,
         AuditSeverity severity = AuditSeverity.Info)
         => throw new NotSupportedException();
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsyncEnumerable(IReadOnlyList<AuditRecord> items)
   {
      for (var i = 0; i < items.Count; i++)
      {
         yield return items[i];
      }

      await Task.CompletedTask;
   }

   private sealed class ControllableAuditRecorder : IAuditRecorder
   {
      public int FailNextWrites;
      public TaskCompletionSource? BlockGate;
      public string? LastActorId { get; private set; }
      public string? LastScopeId { get; private set; }
      public string? LastMessage { get; private set; }

      public ValueTask<AuditRecord> RecordAsync<TEvent>(
         in TEvent auditEvent,
         AuditExtraFieldsAction? extraFields = null,
         AuditSeverity? severityOverride = null,
         CancellationToken ct = default)
         where TEvent : IAuditEvent<TEvent>
         => throw new NotSupportedException();

      public ValueTask<AuditRecord?> RecordDiffAsync<TDiff>(
         string? scopeType,
         string? scopeId,
         string? actorId,
         string? targetId,
         in TDiff before,
         in TDiff after,
         AuditExtraFieldsAction? extraFields = null,
         string? message = null,
         bool recordWhenUnchanged = false,
         string? subjectId = null,
         CancellationToken ct = default)
         where TDiff : IAuditDiffable<TDiff>
         => throw new NotSupportedException();

      public async ValueTask<AuditRecord> RecordRawAsync(
         string eventCode,
         string? scopeType = null,
         string? scopeId = null,
         string? actorId = null,
         string? targetId = null,
         AuditExtraFieldsAction? fields = null,
         string? message = null,
         AuditSeverity severity = AuditSeverity.Info,
         string? category = null,
         CancellationToken ct = default)
      {
         var gate = BlockGate;

         if (gate is not null)
         {
            await gate.Task.ConfigureAwait(false);
         }

         if (Interlocked.Decrement(ref FailNextWrites) >= 0)
         {
            throw new IOException("simulated audit store outage");
         }

         LastActorId = actorId;
         LastScopeId = scopeId;
         LastMessage = message;
         return default!;
      }

      public IAuditOperationScope BeginOperation(
         string operationName,
         string? scopeType = null,
         string? scopeId = null,
         string? actorId = null,
         string? targetId = null,
         string? category = null,
         AuditSeverity severity = AuditSeverity.Info)
         => throw new NotSupportedException();
   }
}
