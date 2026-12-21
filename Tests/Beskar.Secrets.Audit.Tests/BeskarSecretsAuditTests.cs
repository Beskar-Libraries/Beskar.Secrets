using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Secrets.Audit.Extensions;
using Beskar.Secrets.Audit.Sinks;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Extensions;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Secrets.Audit.Tests;

public sealed class BeskarSecretsAuditTests
{
   [Test]
   public async Task AuditSinkCapturesDynamicActorsClassifiesSeveritiesLeaksZeroSecretsAndVerifiesHashChain()
   {
      var currentActor = "deploy-bot";
      var services = new ServiceCollection();

      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
         .AddInMemorySink();

      services.AddBeskarSecretsAudit(o =>
      {
         o.ScopeId = "audit-test-vault";
         o.ActorResolver = _ => currentActor;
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

      await vault.SetUtf8Async("billing/api-key", "TOP_SECRET_VALUE_MUST_NEVER_APPEAR");
      keyRing.CreateKey("pii");

      currentActor = "billing-api";
      using (var entry = (await vault.GetAsync("billing/api-key")).Success!)
      {
         _ = entry.Lease.Length;
      }

      var envelope = protector.EncryptToArray("pii", "customer-data"u8).Success!;
      using (var plain = protector.DecryptToLease(envelope).Success!)
      {
         _ = plain.Length;
      }

      currentActor = "rogue-worker";
      using var scoped = vault.CreateScoped(
         "rogue-worker",
         [SecretPolicyRule.Allow("public/*", SecretPermission.Read)],
         auditSink: secretAuditSink);
      _ = await scoped.GetAsync("billing/api-key");

      currentActor = "ops-admin";
      _ = keyRing.RevokeKey("pii", 1);
      keyRing.RotateKey("pii");
      keyRing.RevokeKey("pii", 1);
      await vault.DestroyAsync("billing/api-key");

      await auditBridge.FlushAsync();

      var records = memorySink.Snapshot();
      await Assert.That(records.Count).IsEqualTo(10);
      await Assert.That(auditBridge.TotalRecorded).IsEqualTo(10L);
      await Assert.That(auditBridge.TotalDropped).IsEqualTo(0L);
      await Assert.That(auditBridge.TotalFailed).IsEqualTo(0L);

      var denial = records.Single(static r => r.EventCode == "secret.access_denied");
      var guarded = records.Single(static r => r.EventCode == "secret.operation_guarded");
      var revoked = records.Single(static r => r.EventCode == "key.revoked");
      var destroyed = records.Single(static r => r.EventCode == "secret.destroyed");

      await Assert.That(denial.Severity).IsEqualTo(AuditSeverity.Security);
      await Assert.That(denial.ActorId).IsEqualTo("rogue-worker");
      await Assert.That(guarded.Severity).IsEqualTo(AuditSeverity.Warning);
      await Assert.That(revoked.Severity).IsEqualTo(AuditSeverity.Critical);
      await Assert.That(destroyed.Severity).IsEqualTo(AuditSeverity.Critical);

      for (var i = 0; i < records.Count; i++)
      {
         await Assert.That(records[i].Message?.Contains("TOP_SECRET_VALUE_MUST_NEVER_APPEAR", StringComparison.Ordinal) ?? false).IsFalse();
      }

      var ordered = records.OrderBy(static r => r.ScopeSequence.Value).ToList();
      var verification = await AuditChainVerifier.VerifyAsync(ToAsyncEnumerable(ordered));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(10L);
   }

   [Test]
   public async Task AuditFiltersSuppressSuccessfulReadsAndCryptoWhilePreservingFailuresAndOrderIndependentDi()
   {
      using var vault = new InMemorySecretVault();
      using var keyRing = new InMemoryKeyRing();
      keyRing.CreateKey("k1");

      var services = new ServiceCollection();
      services.AddBeskarSecrets(vault, keyRing);
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
         .AddInMemorySink();
      services.AddBeskarSecretsAudit(o =>
      {
         o.AuditSuccessfulReads = false;
         o.AuditSuccessfulCryptoOperations = false;
      });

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

      var env = protector.EncryptToArray("k1", "ok"u8).Success!;
      var tampered = env.ToArray();
      tampered[^1] ^= 0xFF;
      _ = protector.DecryptToLease(tampered);

      resolvedSink.Record(new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.SecretRead, "a/b", 1, Succeeded: true));
      resolvedSink.Record(new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.SecretRead, "a/b", 1, Succeeded: false, SecretErrorCode.AccessDenied));

      await bridge.FlushAsync();

      var records = memorySink.Snapshot();
      await Assert.That(records.Count).IsEqualTo(2);
      await Assert.That(records.All(static r => r.Severity == AuditSeverity.Security)).IsTrue();
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsyncEnumerable(IReadOnlyList<AuditRecord> items)
   {
      for (var i = 0; i < items.Count; i++)
      {
         yield return items[i];
      }

      await Task.CompletedTask;
   }
}
