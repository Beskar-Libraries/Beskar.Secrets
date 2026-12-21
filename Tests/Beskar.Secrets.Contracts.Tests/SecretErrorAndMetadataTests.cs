using Beskar.Secrets.Contracts.Attributes;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Contracts.Tests;

public sealed class SecretErrorAndMetadataTests
{
   [Test]
   [Arguments(SecretErrorCode.None)]
   [Arguments(SecretErrorCode.NotFound)]
   [Arguments(SecretErrorCode.KeyNotFound)]
   [Arguments(SecretErrorCode.KeyRevoked)]
   [Arguments(SecretErrorCode.KeyExpired)]
   [Arguments(SecretErrorCode.InvalidPurpose)]
   [Arguments(SecretErrorCode.AuthenticationFailed)]
   [Arguments(SecretErrorCode.InvalidEnvelope)]
   [Arguments(SecretErrorCode.UnsupportedAlgorithm)]
   [Arguments(SecretErrorCode.UnsupportedVersion)]
   [Arguments(SecretErrorCode.VaultSealed)]
   [Arguments(SecretErrorCode.InvalidUnsealKey)]
   [Arguments(SecretErrorCode.VersionConflict)]
   [Arguments(SecretErrorCode.BufferTooSmall)]
   [Arguments(SecretErrorCode.SecretExpired)]
   [Arguments(SecretErrorCode.InvalidArgument)]
   [Arguments(SecretErrorCode.CorruptedData)]
   [Arguments(SecretErrorCode.AccessDenied)]
   [Arguments(SecretErrorCode.VaultLockedOut)]
   [Arguments(SecretErrorCode.RollbackDetected)]
   [Arguments(SecretErrorCode.SecretDestroyed)]
   [Arguments(SecretErrorCode.InvalidEpoch)]
   [Arguments(SecretErrorCode.StorageFailure)]
   [Arguments(SecretErrorCode.OperationGuarded)]
   public async Task EveryDefinedSecretErrorCodeFormatsAndParsesDeterministically(SecretErrorCode code)
   {
      var error = SecretError.Create(code, "diagnostic detail");
      var fastName = code.ToFastString();

      await Assert.That(code.IsFastDefined()).IsTrue();
      await Assert.That(error.Code).IsEqualTo(code);
      await Assert.That(error.Message).IsEqualTo("diagnostic detail");
      await Assert.That(error.ToString()).IsEqualTo($"{fastName}: diagnostic detail");
   }

   [Test]
   [Arguments((byte)24)]
   [Arguments((byte)99)]
   [Arguments((byte)255)]
   public async Task UndefinedEnumRawValuesAreRejectedByFastEnumGuards(byte invalidRawValue)
   {
      await Assert.That(((SecretErrorCode)invalidRawValue).IsFastDefined()).IsFalse();
      await Assert.That(((CipherAlgorithm)invalidRawValue).IsFastDefined()).IsFalse();
      await Assert.That(((KeyPurpose)invalidRawValue).IsFastDefined()).IsFalse();
      await Assert.That(((KeyVersionState)invalidRawValue).IsFastDefined()).IsFalse();
      await Assert.That(((SecretAuditAction)invalidRawValue).IsFastDefined()).IsFalse();
      await Assert.That(((SecretChangeKind)invalidRawValue).IsFastDefined()).IsFalse();
      await Assert.That(((SecretPolicyEffect)invalidRawValue).IsFastDefined()).IsFalse();
      await Assert.That(((SigningAlgorithm)invalidRawValue).IsFastDefined()).IsFalse();
   }

   [Test]
   public async Task ErrorFactoriesProduceExpectedCodesAndFormattedMessages()
   {
      await Assert.That(SecretError.NotFound("db/pass").Code).IsEqualTo(SecretErrorCode.NotFound);
      await Assert.That(SecretError.NotFound("db/pass").Message).Contains("db/pass");
      await Assert.That(SecretError.KeyNotFound("orders").Code).IsEqualTo(SecretErrorCode.KeyNotFound);
      await Assert.That(SecretError.KeyNotFound("orders", 7).Message).Contains("7");
      await Assert.That(SecretError.AuthenticationFailed().Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
      await Assert.That(SecretError.VaultSealed().Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That(SecretError.InvalidArgument("bad").Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(SecretError.VersionConflict("cas").Code).IsEqualTo(SecretErrorCode.VersionConflict);
      await Assert.That(SecretError.AccessDenied("denied").Code).IsEqualTo(SecretErrorCode.AccessDenied);
      await Assert.That(SecretError.CorruptedData("corrupt").Code).IsEqualTo(SecretErrorCode.CorruptedData);
      await Assert.That(SecretError.StorageFailure("io").Code).IsEqualTo(SecretErrorCode.StorageFailure);
      await Assert.That(SecretError.OperationGuarded("guarded").Code).IsEqualTo(SecretErrorCode.OperationGuarded);
   }

   [Test]
   public async Task ForEncryptionKeyProtectsRetentionTagAndDoesNotMutateCallerDictionary()
   {
      var callerTags = new Dictionary<string, string>(StringComparer.Ordinal)
      {
         ["owner"] = "billing",
         [SecretPutOptions.RetainAllVersionsTag] = "false"
      };

      var options = SecretPutOptions.ForEncryptionKey(
         timeToLive: TimeSpan.FromDays(30),
         expectedVersion: 2,
         tags: callerTags);

      await Assert.That(options.MaxVersions).IsEqualTo(0);
      await Assert.That(options.TimeToLive).IsEqualTo(TimeSpan.FromDays(30));
      await Assert.That(options.ExpectedVersion).IsEqualTo(2u);
      await Assert.That(options.Tags is not null).IsTrue();
      await Assert.That(options.Tags![SecretPutOptions.RetainAllVersionsTag]).IsEqualTo("true");
      await Assert.That(options.Tags!["owner"]).IsEqualTo("billing");
      await Assert.That(callerTags[SecretPutOptions.RetainAllVersionsTag]).IsEqualTo("false");

      var minimal = SecretPutOptions.ForEncryptionKey();
      await Assert.That(minimal.Tags![SecretPutOptions.RetainAllVersionsTag]).IsEqualTo("true");
      await Assert.That(minimal.MaxVersions).IsEqualTo(0);
   }

   [Test]
   public async Task SecretEntryMetadataAttributesAndContractRecordsBehaveDeterministically()
   {
      var now = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      var metadata = new SecretMetadata("payments/key", 5, now, now.AddHours(1), false, false, new Dictionary<string, string> { ["env"] = "prod" });
      var lease = SecretLease.FromUtf8("top-secret-value");

      await Assert.That(() => new SecretEntry(metadata, null!)).Throws<ArgumentNullException>();

      var entry = new SecretEntry(metadata, lease);
      await Assert.That(entry.Metadata).IsEqualTo(metadata);
      await Assert.That(entry.ToString()).IsEqualTo("payments/key v5 [REDACTED]");
      await Assert.That(entry.ToString().Contains("top-secret-value", StringComparison.Ordinal)).IsFalse();

      entry.Dispose();
      await Assert.That(lease.IsDisposed).IsTrue();

      var defaultSection = new SecretSectionAttribute();
      var nullSection = new SecretSectionAttribute(null!);
      var namedSection = new SecretSectionAttribute("payments");
      var propAttr = new SecretPropertyAttribute("stripe_key");

      await Assert.That(defaultSection.Prefix).IsEqualTo(string.Empty);
      await Assert.That(nullSection.Prefix).IsEqualTo(string.Empty);
      await Assert.That(namedSection.Prefix).IsEqualTo("payments");
      await Assert.That(propAttr.Name).IsEqualTo("stripe_key");
      await Assert.That(propAttr.Required).IsTrue();

      propAttr.Required = false;
      await Assert.That(propAttr.Required).IsFalse();

      var header = new EnvelopeHeader(2, CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305, "orders", 3, 48, 128);
      var keyInfo = new KeyVersionInfo("orders", 3, CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, KeyVersionState.Active, now, now.AddDays(90));
      var shareHeader = new ShamirShareHeader(1, 3, 5, 32);
      var pubKey = new SigningPublicKeyInfo("jwt", 1, SigningAlgorithm.EcdsaP256Sha256, KeyVersionState.Active, now, now.AddDays(30), [1, 2, 3]);
      var progress = new UnsealProgress(2, 3, false);
      var audit = new SecretAuditEvent(now, SecretAuditAction.SecretRead, "payments/key", 5, true, SecretErrorCode.None);
      var change = new SecretChangeEvent(now, SecretChangeKind.Written, "payments/key", 5);

      await Assert.That(header.KeyVersion).IsEqualTo(3u);
      await Assert.That(keyInfo.State).IsEqualTo(KeyVersionState.Active);
      await Assert.That(shareHeader.Threshold).IsEqualTo((byte)3);
      await Assert.That(pubKey.Algorithm).IsEqualTo(SigningAlgorithm.EcdsaP256Sha256);
      await Assert.That(progress.SubmittedShares).IsEqualTo(2);
      await Assert.That(audit.Action).IsEqualTo(SecretAuditAction.SecretRead);
      await Assert.That(change.Kind).IsEqualTo(SecretChangeKind.Written);
   }
}
