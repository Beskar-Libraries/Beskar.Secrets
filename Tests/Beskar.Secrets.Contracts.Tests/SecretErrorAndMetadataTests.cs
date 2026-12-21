using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Contracts.Tests;

public sealed class SecretErrorAndMetadataTests
{
   [Test]
   public async Task ErrorFactoriesAndPutOptionsWorkDeterministically()
   {
      var notFound = SecretError.NotFound("db/pass");
      var keyNotFound = SecretError.KeyNotFound("pii", 3);
      var guarded = SecretError.OperationGuarded("blocked");
      var byokOptions = SecretPutOptions.ForEncryptionKey(TimeSpan.FromDays(30));

      await Assert.That(notFound.Code).IsEqualTo(SecretErrorCode.NotFound);
      await Assert.That(keyNotFound.Message.Contains("3", StringComparison.Ordinal)).IsTrue();
      await Assert.That(guarded.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
      await Assert.That(byokOptions.MaxVersions).IsEqualTo(0);
      await Assert.That(byokOptions.Tags is not null && byokOptions.Tags[SecretPutOptions.RetainAllVersionsTag] == "true").IsTrue();
   }

   [Test]
   public async Task SecretEntryRedactsToStringAndDisposesLease()
   {
      var lease = SecretLease.FromUtf8("hidden-secret");
      var metadata = new SecretMetadata("app/key", 2, DateTimeOffset.UnixEpoch, null, false, false);
      var entry = new SecretEntry(metadata, lease);

      await Assert.That(entry.ToString()).IsEqualTo("app/key v2 [REDACTED]");

      entry.Dispose();
      await Assert.That(lease.IsDisposed).IsTrue();
   }
}
