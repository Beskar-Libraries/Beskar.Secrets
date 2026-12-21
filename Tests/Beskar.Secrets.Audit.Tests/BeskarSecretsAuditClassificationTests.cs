using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Secrets.Audit.Extensions;
using Beskar.Secrets.Audit.Options;
using Beskar.Secrets.Audit.Sinks;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Audit.Tests;

public sealed class BeskarSecretsAuditClassificationTests
{
   [Test]
   [MatrixDataSource]
   public async Task EverySecretAuditActionMapsToExpectedEventCodeAndSeverityForSuccessAndFailure(
      [Matrix(
         SecretAuditAction.SecretRead,
         SecretAuditAction.SecretWritten,
         SecretAuditAction.SecretDeleted,
         SecretAuditAction.KeyCreated,
         SecretAuditAction.KeyRotated,
         SecretAuditAction.KeyRevoked,
         SecretAuditAction.VaultUnsealed,
         SecretAuditAction.VaultSealed,
         SecretAuditAction.VaultMasterKeyRotated,
         SecretAuditAction.EnvelopeEncrypted,
         SecretAuditAction.EnvelopeDecrypted,
         SecretAuditAction.EnvelopeRewrapped,
         SecretAuditAction.AccessDenied,
         SecretAuditAction.SecretUndeleted,
         SecretAuditAction.SecretDestroyed,
         SecretAuditAction.ClusterKeyRotated,
         SecretAuditAction.VaultCompacted,
         SecretAuditAction.OperationGuarded,
         SecretAuditAction.UnsealFailed)] SecretAuditAction action,
      [Matrix(true, false)] bool succeeded)
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      services.AddBeskarSecretsAudit();

      await using var provider = services.BuildServiceProvider();
      var bridge = provider.GetRequiredService<BeskarSecretsAuditSink>();
      var memorySink = provider.GetRequiredService<InMemoryAuditSink>();

      var errorCode = succeeded ? SecretErrorCode.None : SecretErrorCode.StorageFailure;
      var evt = new SecretAuditEvent(new DateTimeOffset(2026, 6, 15, 0, 0, 0, TimeSpan.Zero), action, "target/item", 7, succeeded, errorCode);
      bridge.Record(in evt);
      await bridge.FlushAsync();

      var record = memorySink.Snapshot().Single();
      var expected = ResolveExpectedClassification(action, succeeded);

      await Assert.That(record.EventCode).IsEqualTo(expected.EventCode);
      await Assert.That(record.Severity).IsEqualTo(expected.Severity);
      await Assert.That(record.TargetId).IsEqualTo("target/item");
      await Assert.That(record.Category).IsEqualTo("Secrets");
      await Assert.That(record.ScopeType).IsEqualTo("secrets");
      await Assert.That(record.Message).IsNotNull();
      await Assert.That(record.Message!.Length).IsGreaterThan(0);
   }

   [Test]
   [Arguments(SecretErrorCode.None, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.NotFound, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.KeyNotFound, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.KeyRevoked, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.KeyExpired, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.InvalidPurpose, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.AuthenticationFailed, AuditSeverity.Security)]
   [Arguments(SecretErrorCode.InvalidEnvelope, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.UnsupportedAlgorithm, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.UnsupportedVersion, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.VaultSealed, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.InvalidUnsealKey, AuditSeverity.Security)]
   [Arguments(SecretErrorCode.VersionConflict, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.BufferTooSmall, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.SecretExpired, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.InvalidArgument, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.CorruptedData, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.AccessDenied, AuditSeverity.Security)]
   [Arguments(SecretErrorCode.VaultLockedOut, AuditSeverity.Security)]
   [Arguments(SecretErrorCode.RollbackDetected, AuditSeverity.Security)]
   [Arguments(SecretErrorCode.SecretDestroyed, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.InvalidEpoch, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.StorageFailure, AuditSeverity.Warning)]
   [Arguments(SecretErrorCode.OperationGuarded, AuditSeverity.Warning)]
   public async Task EverySecretErrorCodeClassifiesFailureSeverityAccurately(
      SecretErrorCode errorCode,
      AuditSeverity expectedSeverity)
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      services.AddBeskarSecretsAudit();

      await using var provider = services.BuildServiceProvider();
      var bridge = provider.GetRequiredService<BeskarSecretsAuditSink>();
      var memorySink = provider.GetRequiredService<InMemoryAuditSink>();

      var evt = new SecretAuditEvent(DateTimeOffset.UnixEpoch, SecretAuditAction.SecretRead, "sec/a", 1, Succeeded: false, errorCode);
      bridge.Record(in evt);
      await bridge.FlushAsync();

      var record = memorySink.Snapshot().Single();
      await Assert.That(record.Severity).IsEqualTo(expectedSeverity);
   }

   [Test]
   [MatrixDataSource]
   public async Task NoiseFilterMatrixSuppressesOnlyConfiguredSuccessfulEventsAndNeverDropsFailures(
      [Matrix(true, false)] bool auditSuccessfulReads,
      [Matrix(true, false)] bool auditSuccessfulCrypto,
      [Matrix(
         SecretAuditAction.SecretRead,
         SecretAuditAction.EnvelopeEncrypted,
         SecretAuditAction.EnvelopeDecrypted,
         SecretAuditAction.EnvelopeRewrapped,
         SecretAuditAction.SecretWritten)] SecretAuditAction action,
      [Matrix(true, false)] bool succeeded)
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      services.AddBeskarSecretsAudit(o =>
      {
         o.AuditSuccessfulReads = auditSuccessfulReads;
         o.AuditSuccessfulCryptoOperations = auditSuccessfulCrypto;
      });

      await using var provider = services.BuildServiceProvider();
      var bridge = provider.GetRequiredService<BeskarSecretsAuditSink>();
      var memorySink = provider.GetRequiredService<InMemoryAuditSink>();

      var evt = new SecretAuditEvent(DateTimeOffset.UnixEpoch, action, "x", 1, succeeded, succeeded ? SecretErrorCode.None : SecretErrorCode.AccessDenied);
      bridge.Record(in evt);
      await bridge.FlushAsync();

      var shouldRecord = !succeeded
         || (action == SecretAuditAction.SecretRead && auditSuccessfulReads)
         || (action is SecretAuditAction.EnvelopeEncrypted or SecretAuditAction.EnvelopeDecrypted or SecretAuditAction.EnvelopeRewrapped && auditSuccessfulCrypto)
         || action == SecretAuditAction.SecretWritten;

      await Assert.That(memorySink.Snapshot().Count).IsEqualTo(shouldRecord ? 1 : 0);
   }

   private static (string EventCode, AuditSeverity Severity) ResolveExpectedClassification(SecretAuditAction action, bool succeeded)
   {
      var defaults = new SecretAuditOptions();

      if (!succeeded)
      {
         return action switch
         {
            SecretAuditAction.AccessDenied => ("secret.access_denied", defaults.SecuritySeverity),
            SecretAuditAction.UnsealFailed => ("vault.unseal.failed", defaults.SecuritySeverity),
            SecretAuditAction.OperationGuarded => ("secret.operation_guarded", defaults.GuardedOperationSeverity),
            SecretAuditAction.SecretRead => ("secret.read.failed", AuditSeverity.Warning),
            SecretAuditAction.SecretWritten => ("secret.write.failed", AuditSeverity.Warning),
            SecretAuditAction.SecretDeleted => ("secret.delete.failed", AuditSeverity.Warning),
            SecretAuditAction.SecretUndeleted => ("secret.undelete.failed", AuditSeverity.Warning),
            SecretAuditAction.SecretDestroyed => ("secret.destroy.failed", AuditSeverity.Warning),
            SecretAuditAction.KeyCreated => ("key.create.failed", AuditSeverity.Warning),
            SecretAuditAction.KeyRotated => ("key.rotate.failed", AuditSeverity.Warning),
            SecretAuditAction.KeyRevoked => ("key.revoke.failed", AuditSeverity.Warning),
            SecretAuditAction.VaultUnsealed => ("vault.unseal.failed", defaults.SecuritySeverity),
            SecretAuditAction.VaultSealed => ("vault.seal.failed", AuditSeverity.Warning),
            SecretAuditAction.VaultMasterKeyRotated => ("vault.master_key.rotate_failed", defaults.SecuritySeverity),
            SecretAuditAction.EnvelopeEncrypted => ("envelope.encrypt.failed", AuditSeverity.Warning),
            SecretAuditAction.EnvelopeDecrypted => ("envelope.decrypt.failed", AuditSeverity.Warning),
            SecretAuditAction.EnvelopeRewrapped => ("envelope.rewrap.failed", AuditSeverity.Warning),
            SecretAuditAction.ClusterKeyRotated => ("cluster.sealing_epoch.rotate_failed", defaults.SecuritySeverity),
            SecretAuditAction.VaultCompacted => ("cluster.vault.compact_failed", AuditSeverity.Warning),
            _ => ("secret.operation.failed", AuditSeverity.Warning)
         };
      }

      return action switch
      {
         SecretAuditAction.SecretRead => ("secret.read", defaults.ReadSeverity),
         SecretAuditAction.SecretWritten => ("secret.written", defaults.MutationSeverity),
         SecretAuditAction.SecretDeleted => ("secret.deleted", AuditSeverity.Warning),
         SecretAuditAction.SecretUndeleted => ("secret.undeleted", defaults.MutationSeverity),
         SecretAuditAction.SecretDestroyed => ("secret.destroyed", defaults.DestructiveSeverity),
         SecretAuditAction.KeyCreated => ("key.created", defaults.MutationSeverity),
         SecretAuditAction.KeyRotated => ("key.rotated", defaults.MutationSeverity),
         SecretAuditAction.KeyRevoked => ("key.revoked", defaults.DestructiveSeverity),
         SecretAuditAction.VaultUnsealed => ("vault.unsealed", defaults.MutationSeverity),
         SecretAuditAction.VaultSealed => ("vault.sealed", defaults.MutationSeverity),
         SecretAuditAction.VaultMasterKeyRotated => ("vault.master_key.rotated", defaults.DestructiveSeverity),
         SecretAuditAction.EnvelopeEncrypted => ("envelope.encrypted", defaults.CryptoSeverity),
         SecretAuditAction.EnvelopeDecrypted => ("envelope.decrypted", defaults.CryptoSeverity),
         SecretAuditAction.EnvelopeRewrapped => ("envelope.rewrapped", AuditSeverity.Info),
         SecretAuditAction.ClusterKeyRotated => ("cluster.sealing_epoch.rotated", defaults.DestructiveSeverity),
         SecretAuditAction.VaultCompacted => ("cluster.vault.compacted", defaults.MutationSeverity),
         SecretAuditAction.AccessDenied => ("secret.access_denied", defaults.SecuritySeverity),
         SecretAuditAction.OperationGuarded => ("secret.operation_guarded", defaults.GuardedOperationSeverity),
         SecretAuditAction.UnsealFailed => ("vault.unseal.failed", defaults.SecuritySeverity),
         _ => ("secret.operation", AuditSeverity.Info)
      };
   }
}
