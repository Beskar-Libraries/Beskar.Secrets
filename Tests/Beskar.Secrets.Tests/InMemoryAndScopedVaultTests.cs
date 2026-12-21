using Beskar.Secrets.Access;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Tests.Support;
using Beskar.Secrets.Vault;

namespace Beskar.Secrets.Tests;

public sealed class InMemoryAndScopedVaultTests
{
   [Test]
   public async Task VersioningCasTtlSoftDeleteDestroyAndRetentionGuardWorkDeterministically()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
      var observer = new RecordingChangeObserver();
      using var vault = new InMemorySecretVault(clock);
      using var sub = vault.Subscribe(observer);

      var v1 = await vault.SetUtf8Async("app/token", "tok-v1", new SecretPutOptions { ExpectedVersion = 0, TimeToLive = TimeSpan.FromMinutes(30) });
      await Assert.That(v1.IsSuccess).IsTrue();
      await Assert.That(v1.Success.Version).IsEqualTo(1u);

      var conflict = await vault.SetUtf8Async("app/token", "bad", new SecretPutOptions { ExpectedVersion = 0 });
      await Assert.That(conflict.Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);

      clock.Advance(TimeSpan.FromMinutes(40));
      var expiredRead = await vault.GetAsync("app/token");
      await Assert.That(expiredRead.Error.Code).IsEqualTo(SecretErrorCode.SecretExpired);

      var historicalRead = await vault.GetHistoricalForDecryptionAsync("app/token", 1);
      await Assert.That(historicalRead.IsSuccess).IsTrue();
      using (var h = historicalRead.Success!)
      {
         await Assert.That(h.Lease.ExposeUtf8String()).IsEqualTo("tok-v1");
      }

      await Assert.That((await vault.SetUtf8Async("app/token", "tok-v2", new SecretPutOptions { ExpectedVersion = 1 })).IsSuccess).IsTrue();
      await Assert.That((await vault.DeleteAsync("app/token")).IsSuccess).IsTrue();
      await Assert.That((await vault.GetAsync("app/token")).Error.Code).IsEqualTo(SecretErrorCode.NotFound);

      await Assert.That((await vault.UndeleteAsync("app/token")).IsSuccess).IsTrue();
      using (var restored = (await vault.GetAsync("app/token")).Success!)
      {
         await Assert.That(restored.Lease.ExposeUtf8String()).IsEqualTo("tok-v2");
      }

      await Assert.That((await vault.DestroyAsync("app/token")).IsSuccess).IsTrue();
      await Assert.That((await vault.UndeleteAsync("app/token")).Error.Code).IsEqualTo(SecretErrorCode.SecretDestroyed);
      await Assert.That(observer.Snapshot().Count).IsGreaterThanOrEqualTo(5);
   }

   [Test]
   public async Task ScopedSecretVaultEnforcesPolicyFiltersListsObserversAndAuditsDenials()
   {
      var audit = new RecordingAuditSink();
      var scopedObserver = new RecordingChangeObserver();
      using var vault = new InMemorySecretVault(auditSink: audit);

      await vault.SetUtf8Async("payments/stripe", "sk_live_1");
      await vault.SetUtf8Async("payments/admin/root", "root_secret");
      await vault.SetUtf8Async("auth/jwt", "jwt_secret");

      using var scoped = vault.CreateScoped(
         "payments-worker",
         [
            SecretPolicyRule.Allow("payments/**", SecretPermission.Read | SecretPermission.List),
            SecretPolicyRule.Deny("payments/admin/**", SecretPermission.All)
         ],
         auditSink: audit);

      using var sub = scoped.Subscribe(scopedObserver);

      using (var allowed = (await scoped.GetAsync("payments/stripe")).Success!)
      {
         await Assert.That(allowed.Lease.ExposeUtf8String()).IsEqualTo("sk_live_1");
      }

      var deniedAdmin = await scoped.GetAsync("payments/admin/root");
      var deniedAuth = await scoped.GetAsync("auth/jwt");
      var deniedWrite = await scoped.SetUtf8Async("payments/stripe", "nope");
      var names = (await scoped.ListNamesAsync()).Success!;

      await Assert.That(deniedAdmin.Error.Code).IsEqualTo(SecretErrorCode.AccessDenied);
      await Assert.That(deniedAuth.Error.Code).IsEqualTo(SecretErrorCode.AccessDenied);
      await Assert.That(deniedWrite.Error.Code).IsEqualTo(SecretErrorCode.AccessDenied);
      await Assert.That(names.Count).IsEqualTo(1);
      await Assert.That(names[0]).IsEqualTo("payments/stripe");

      await vault.SetUtf8Async("auth/jwt", "jwt_secret_v2");
      await vault.SetUtf8Async("payments/stripe", "sk_live_2");

      var observed = scopedObserver.Snapshot();
      await Assert.That(observed.Count).IsEqualTo(1);
      await Assert.That(observed[0].SecretName).IsEqualTo("payments/stripe");
      await Assert.That(audit.Snapshot().Count(static e => e.Action == SecretAuditAction.AccessDenied)).IsEqualTo(3);
   }
}
