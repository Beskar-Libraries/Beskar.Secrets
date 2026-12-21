using System.Buffers.Binary;
using System.Text;
using Beskar.Secrets.Access;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Tests.Support;
using Beskar.Secrets.Vault;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Tests;

public sealed class InMemoryAndScopedVaultTests
{
   [Test]
   public async Task VersioningCasTtlSoftDeleteDestroyRetentionAndByokGuardWorkDeterministically()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      var audit = new RecordingAuditSink();
      var observer = new RecordingChangeObserver();
      using var vault = new InMemorySecretVault(clock, audit);
      using var sub = vault.Subscribe(observer);

      await Assert.That((await vault.SetUtf8Async("", "x")).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That((await vault.SetUtf8Async("db/pass", "x", new SecretPutOptions(MaxVersions: -1))).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);

      var v1 = await vault.SetUtf8Async("db/pass", "v1-secret", new SecretPutOptions(TimeToLive: TimeSpan.FromMinutes(10), ExpectedVersion: 0, MaxVersions: 2, Tags: new Dictionary<string, string> { ["tier"] = "primary" }));
      await Assert.That(v1.IsSuccess).IsTrue();
      await Assert.That(v1.Success.Version).IsEqualTo(1u);
      await Assert.That(v1.Success.Tags!["tier"]).IsEqualTo("primary");

      var casFail = await vault.SetUtf8Async("db/pass", "conflict", new SecretPutOptions(ExpectedVersion: 0));
      await Assert.That(casFail.Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);

      var v2 = await vault.SetUtf8Async("db/pass", "v2-secret", new SecretPutOptions(TimeToLive: TimeSpan.FromMinutes(10), ExpectedVersion: 1, MaxVersions: 2));
      var v3 = await vault.SetUtf8Async("db/pass", "v3-secret", new SecretPutOptions(TimeToLive: TimeSpan.FromMinutes(10), ExpectedVersion: 2, MaxVersions: 2));
      await Assert.That(v2.Success.Version).IsEqualTo(2u);
      await Assert.That(v3.Success.Version).IsEqualTo(3u);

      var pruned = await vault.GetAsync("db/pass", 1);
      await Assert.That(pruned.Error.Code).IsEqualTo(SecretErrorCode.NotFound);

      clock.Advance(TimeSpan.FromMinutes(10));
      await Assert.That((await vault.GetAsync("db/pass")).Error.Code).IsEqualTo(SecretErrorCode.SecretExpired);
      await Assert.That((await vault.ListNamesAsync()).Success!.Count).IsEqualTo(0);

      using var historical = (await vault.GetHistoricalForDecryptionAsync("db/pass", 3)).Success!;
      await Assert.That(historical.Lease.ExposeUtf8String()).IsEqualTo("v3-secret");

      await Assert.That((await vault.SetUtf8Async("byok/key", "material-v1", SecretPutOptions.ForEncryptionKey())).IsSuccess).IsTrue();
      var pruneAttempt = await vault.SetUtf8Async("byok/key", "material-v2", new SecretPutOptions(MaxVersions: 1));
      await Assert.That(pruneAttempt.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

      var rotatedByok = await vault.SetUtf8Async("byok/key", "material-v2");
      await Assert.That(rotatedByok.IsSuccess).IsTrue();
      await Assert.That(rotatedByok.Success.Tags![SecretPutOptions.RetainAllVersionsTag]).IsEqualTo("true");

      await Assert.That((await vault.DeleteAsync("byok/key")).IsSuccess).IsTrue();
      await Assert.That((await vault.GetAsync("byok/key")).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
      await Assert.That((await vault.GetMetadataAsync("byok/key")).Error.Code).IsEqualTo(SecretErrorCode.NotFound);

      await Assert.That((await vault.UndeleteAsync("byok/key")).IsSuccess).IsTrue();
      using var restored = (await vault.GetAsync("byok/key")).Success!;
      await Assert.That(restored.Lease.ExposeUtf8String()).IsEqualTo("material-v2");

      await Assert.That((await vault.DestroyAsync("byok/key", 1)).IsSuccess).IsTrue();
      await Assert.That((await vault.GetAsync("byok/key", 1)).Error.Code).IsEqualTo(SecretErrorCode.SecretDestroyed);
      await Assert.That((await vault.DestroyAsync("byok/key")).IsSuccess).IsTrue();
      await Assert.That((await vault.GetAsync("byok/key")).Error.Code).IsEqualTo(SecretErrorCode.SecretDestroyed);
      await Assert.That((await vault.GetMetadataAsync("byok/key")).Error.Code).IsEqualTo(SecretErrorCode.SecretDestroyed);

      var events = observer.Snapshot();
      await Assert.That(events.Any(e => e.Kind == SecretChangeKind.Written)).IsTrue();
      await Assert.That(events.Any(e => e.Kind == SecretChangeKind.SoftDeleted)).IsTrue();
      await Assert.That(events.Any(e => e.Kind == SecretChangeKind.Undeleted)).IsTrue();
      await Assert.That(events.Any(e => e.Kind == SecretChangeKind.Destroyed)).IsTrue();
   }

   [Test]
   public async Task BinarySnapshotRoundtripDiffsObserversAndRejectsCorruption()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      using var source = new InMemorySecretVault(clock);
      using var target = new InMemorySecretVault(clock);

      await source.SetUtf8Async("alpha/a", "val-a1", new SecretPutOptions(Tags: new Dictionary<string, string> { ["k"] = "v" }));
      await source.SetUtf8Async("alpha/b", "val-b1", new SecretPutOptions(TimeToLive: TimeSpan.FromHours(1)));
      await source.SetUtf8Async("alpha/c", "val-c1");
      await source.DeleteAsync("alpha/c");
      await source.SetUtf8Async("alpha/d", "val-d1");
      await source.DestroyAsync("alpha/d");
      await source.SetUtf8Async("alpha/empty", "");

      await target.SetUtf8Async("alpha/removed", "gone");

      var observer = new RecordingChangeObserver();
      using var sub = target.Subscribe(observer);

      using var snapshot = source.ExportBinarySnapshot();
      await Assert.That(target.RestoreBinarySnapshot(snapshot.AsSpan(), notifyObservers: true).IsSuccess).IsTrue();

      using var readA = (await target.GetAsync("alpha/a")).Success!;
      await Assert.That(readA.Lease.ExposeUtf8String()).IsEqualTo("val-a1");
      await Assert.That(readA.Metadata.Tags!["k"]).IsEqualTo("v");

      using var readEmpty = (await target.GetAsync("alpha/empty")).Success!;
      await Assert.That(readEmpty.Lease.Length).IsEqualTo(0);

      await Assert.That((await target.GetAsync("alpha/c")).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
      await Assert.That((await target.GetAsync("alpha/d")).Error.Code).IsEqualTo(SecretErrorCode.SecretDestroyed);
      await Assert.That((await target.GetAsync("alpha/removed")).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
      var diffEvents = observer.Snapshot();
      await Assert.That(diffEvents.Any(e => e.SecretName == "alpha/a" && e.Kind == SecretChangeKind.Written)).IsTrue();
      await Assert.That(diffEvents.Any(e => e.SecretName == "alpha/removed" && e.Kind == SecretChangeKind.Destroyed)).IsTrue();

      await Assert.That(target.RestoreBinarySnapshot([1, 2, 3]).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
      var badMagic = snapshot.AsSpan().ToArray();
      badMagic[0] ^= 0xFF;
      await Assert.That(target.RestoreBinarySnapshot(badMagic).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
      var badVersion = snapshot.AsSpan().ToArray();
      badVersion[4] = 99;
      await Assert.That(target.RestoreBinarySnapshot(badVersion).Error.Code).IsEqualTo(SecretErrorCode.UnsupportedVersion);
   }

   [Test]
   public async Task FaultyObserverDoesNotBreakSiblingObserversAndDisposeFailsClosed()
   {
      using var vault = new InMemorySecretVault();
      var healthy = new RecordingChangeObserver();
      var throwing = new ThrowingChangeObserver();

      using var sub1 = vault.Subscribe(throwing);
      using var sub2 = vault.Subscribe(healthy);

      using var lease = SecretLease.FromUtf8("lease-val");
      await Assert.That((await vault.SetLeaseAsync("svc/token", lease)).IsSuccess).IsTrue();
      await Assert.That(healthy.Snapshot().Count).IsEqualTo(1);

      sub2.Dispose();
      await vault.SetUtf8Async("svc/token", "updated");
      await Assert.That(healthy.Snapshot().Count).IsEqualTo(1);

      using var cts = new CancellationTokenSource();
      cts.Cancel();
      await Assert.That(async () => await vault.GetAsync("svc/token", ct: cts.Token)).Throws<OperationCanceledException>();

      vault.ClearAndZero();
      await Assert.That((await vault.ListNamesAsync()).Success!.Count).IsEqualTo(0);

      vault.Dispose();
      await Assert.That(() => vault.Get("svc/token")).Throws<ObjectDisposedException>();
   }

   [Test]
   [Arguments(SecretPermission.Read)]
   [Arguments(SecretPermission.Write)]
   [Arguments(SecretPermission.Delete)]
   [Arguments(SecretPermission.Undelete)]
   [Arguments(SecretPermission.Destroy)]
   [Arguments(SecretPermission.List)]
   [Arguments(SecretPermission.ReadMetadata)]
   public async Task ScopedSecretVaultEnforcesEverySinglePermissionIndependentlyAndAuditsDenials(SecretPermission granted)
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      var auditEvents = new List<SecretAuditEvent>();
      var sink = new DelegateSecretAuditSink(evt => auditEvents.Add(evt));

      using var root = new InMemorySecretVault(clock);
      await root.SetUtf8Async("payments/stripe", "sk_live_1");
      await root.SetUtf8Async("payments/deleted", "sk_del");
      await root.DeleteAsync("payments/deleted");
      await root.SetUtf8Async("admin/root", "root_secret");

      using var scoped = root.CreateScoped(
         "worker",
         [SecretPolicyRule.Allow("payments/**", granted)],
         clock,
         sink);

      await Assert.That(scoped.PrincipalName).IsEqualTo("worker");

      var readRes = await scoped.GetAsync("payments/stripe");
      await Assert.That(readRes.IsSuccess).IsEqualTo(granted == SecretPermission.Read);

      if (readRes.IsSuccess)
      {
         readRes.Success!.Dispose();
      }
      else
      {
         await Assert.That(readRes.Error.Code).IsEqualTo(SecretErrorCode.AccessDenied);
      }

      var histRes = await scoped.GetHistoricalForDecryptionAsync("payments/stripe", 1);
      await Assert.That(histRes.IsSuccess).IsEqualTo(granted == SecretPermission.Read);

      if (histRes.IsSuccess)
      {
         histRes.Success!.Dispose();
      }

      var writeRes = await scoped.SetUtf8Async("payments/new", "val");
      await Assert.That(writeRes.IsSuccess).IsEqualTo(granted == SecretPermission.Write);

      var delRes = await scoped.DeleteAsync("payments/stripe");
      await Assert.That(delRes.IsSuccess).IsEqualTo(granted == SecretPermission.Delete);

      var undelRes = await scoped.UndeleteAsync("payments/deleted");
      await Assert.That(undelRes.IsSuccess).IsEqualTo(granted == SecretPermission.Undelete);

      var metaRes = await scoped.GetMetadataAsync("payments/stripe");
      await Assert.That(metaRes.IsSuccess).IsEqualTo(granted == SecretPermission.ReadMetadata);

      var versRes = await scoped.GetVersionsAsync("payments/stripe");
      await Assert.That(versRes.IsSuccess).IsEqualTo(granted == SecretPermission.ReadMetadata);

      var listRes = await scoped.ListNamesAsync();
      await Assert.That(listRes.IsSuccess).IsTrue();
      await Assert.That(listRes.Success!.Contains("admin/root")).IsFalse();
      await Assert.That(listRes.Success!.Any(n => n.StartsWith("payments/", StringComparison.Ordinal))).IsEqualTo(granted == SecretPermission.List);

      var destroyRes = await scoped.DestroyAsync("payments/stripe", 1);
      await Assert.That(destroyRes.IsSuccess).IsEqualTo(granted == SecretPermission.Destroy);

      await Assert.That(auditEvents.Any(e => e.Action == SecretAuditAction.AccessDenied && !e.Succeeded)).IsTrue();
   }

   [Test]
   public async Task ScopedSecretVaultFiltersChangeEventsSupportsNestingAndLeavesRootOpenOnDispose()
   {
      using var root = new InMemorySecretVault();
      var outer = root.CreateScoped("outer", [SecretPolicyRule.Allow("payments/**", SecretPermission.All)]);
      var inner = outer.CreateScoped(
         "inner",
         [
            SecretPolicyRule.Allow("payments/**", SecretPermission.Read | SecretPermission.List),
            SecretPolicyRule.Deny("payments/restricted/**", SecretPermission.All)
         ]);

      var observer = new RecordingChangeObserver();
      using var sub = inner.Subscribe(observer);

      await root.SetUtf8Async("admin/root", "x");
      await root.SetUtf8Async("payments/restricted/master", "y");
      await root.SetUtf8Async("payments/stripe", "z");

      var scopedEvents = observer.Snapshot();
      await Assert.That(scopedEvents.Count).IsEqualTo(1);
      await Assert.That(scopedEvents[0].SecretName).IsEqualTo("payments/stripe");
      await Assert.That((await inner.SetUtf8Async("payments/stripe", "w")).Error.Code).IsEqualTo(SecretErrorCode.AccessDenied);
      await Assert.That((await inner.GetAsync("payments/restricted/master")).Error.Code).IsEqualTo(SecretErrorCode.AccessDenied);

      inner.Dispose();
      outer.Dispose();

      using var stillAlive = (await root.GetAsync("payments/stripe")).Success!;
      await Assert.That(stillAlive.Lease.ExposeUtf8String()).IsEqualTo("z");
   }

   [Test]
   public async Task SoftDeletingSecretBlocksHistoricalVersionsAndRestoresNonDestroyedVersionsOnUndelete()
   {
      using var vault = new InMemorySecretVault();

      await vault.SetUtf8Async("db/password", "secret-v1");
      await vault.SetUtf8Async("db/password", "secret-v2");
      await vault.SetUtf8Async("db/password", "secret-v3");
      await vault.DestroyAsync("db/password", version: 1);
      await vault.DeleteAsync("db/password");

      await Assert.That((await vault.GetAsync("db/password")).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
      await Assert.That((await vault.GetAsync("db/password", version: 2)).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
      await Assert.That((await vault.GetHistoricalForDecryptionAsync("db/password", version: 2)).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
      await Assert.That((await vault.GetAsync("db/password", version: 1)).Error.Code).IsEqualTo(SecretErrorCode.SecretDestroyed);

      await Assert.That((await vault.UndeleteAsync("db/password")).IsSuccess).IsTrue();

      using var v2 = (await vault.GetAsync("db/password", version: 2)).Success!;
      await Assert.That(v2.Lease.ExposeUtf8String()).IsEqualTo("secret-v2");
      await Assert.That((await vault.GetAsync("db/password", version: 1)).Error.Code).IsEqualTo(SecretErrorCode.SecretDestroyed);
   }

   [Test]
   public async Task MetadataTagsAreReadOnlyNullTagValuesAndNonPositiveTtlAreRejectedAndSnapshotBoundsTagCount()
   {
      using var vault = new InMemorySecretVault();

      await Assert.That((await vault.SetUtf8Async("bad/ttl", "x", new SecretPutOptions(TimeToLive: TimeSpan.Zero))).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That((await vault.SetUtf8Async("bad/ttl", "x", new SecretPutOptions(TimeToLive: TimeSpan.FromSeconds(-1)))).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That((await vault.SetUtf8Async("bad/tag", "x", new SecretPutOptions(Tags: new Dictionary<string, string> { ["k"] = null! }))).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);

      var meta = (await vault.SetUtf8Async("byok/key", "material-v1", SecretPutOptions.ForEncryptionKey())).Success;
      await Assert.That(meta.Tags is IDictionary<string, string> { IsReadOnly: false }).IsFalse();

      using var snap = vault.ExportBinarySnapshot();
      var corruptedTagCount = snap.AsSpan().ToArray();
      var tagCountOffset = 4 + 1 + 4 + 4 + "byok/key".Length + 4 + 8 + 1 + 1 + 1;
      BinaryPrimitives.WriteInt32BigEndian(corruptedTagCount.AsSpan(tagCountOffset, 4), 200_000_000);

      var allocBefore = GC.GetAllocatedBytesForCurrentThread();
      var restore = vault.RestoreBinarySnapshot(corruptedTagCount);
      var allocAfter = GC.GetAllocatedBytesForCurrentThread();

      await Assert.That(restore.Failed).IsTrue();
      await Assert.That(restore.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
      await Assert.That(allocAfter - allocBefore).IsLessThan(1_000_000L);
   }

   private sealed class ThrowingChangeObserver : ISecretChangeObserver
   {
      public void OnChanged(in SecretChangeEvent changeEvent)
         => throw new InvalidOperationException("simulated observer fault");
   }

   [Test]
   public async Task UndeleteRestoresSoftDeletedHistoricalVersionsEvenAfterNewerVersionWritten()
   {
      using var vault = new InMemorySecretVault();

      await Assert.That((await vault.SetUtf8Async("k/hist", "v1-data")).IsSuccess).IsTrue();
      await Assert.That((await vault.DeleteAsync("k/hist")).IsSuccess).IsTrue();
      await Assert.That((await vault.SetUtf8Async("k/hist", "v2-data")).IsSuccess).IsTrue();
      await Assert.That((await vault.GetHistoricalForDecryptionAsync("k/hist", 1)).Error.Code).IsEqualTo(SecretErrorCode.NotFound);

      await Assert.That((await vault.UndeleteAsync("k/hist")).IsSuccess).IsTrue();

      using var v1 = (await vault.GetHistoricalForDecryptionAsync("k/hist", 1)).Success!;
      await Assert.That(v1.Lease.ExposeUtf8String()).IsEqualTo("v1-data");
   }

   [Test]
   public async Task SetRejectsOverflowingTimeToLiveAndReentrantAuditSinkDoesNotDeadlock()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      InMemorySecretVault? vaultRef = null;
      InMemoryKeyRing? ringRef = null;
      AsymmetricSigningKeyRing? asymRef = null;
      var reentrantReads = 0;

      var reentrantSink = new DelegateSecretAuditSink(evt =>
      {
         if (evt.Action == SecretAuditAction.SecretWritten && Interlocked.Increment(ref reentrantReads) == 1)
         {
            _ = vaultRef!.GetMetadata("s/reentrant");
         }
         else if (evt.Action == SecretAuditAction.KeyCreated && evt.Target == "k-sym")
         {
            _ = ringRef!.GetPrimaryKeyInfo("k-sym");
         }
         else if (evt.Action == SecretAuditAction.KeyCreated && evt.Target == "k-asym")
         {
            _ = asymRef!.ExportPublicKeys("k-asym");
         }
      });

      using var vault = new InMemorySecretVault(clock, reentrantSink);
      using var ring = new InMemoryKeyRing(clock, reentrantSink);
      using var asym = new AsymmetricSigningKeyRing(clock, reentrantSink);
      vaultRef = vault;
      ringRef = ring;
      asymRef = asym;

      var overflowSet = await vault.SetUtf8Async("s/overflow", "x", new SecretPutOptions(TimeToLive: TimeSpan.MaxValue));
      await Assert.That(overflowSet.Failed).IsTrue();
      await Assert.That(overflowSet.Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);

      await Assert.That((await vault.SetUtf8Async("s/reentrant", "ok")).IsSuccess).IsTrue();
      await Assert.That(ring.CreateKey("k-sym").IsSuccess).IsTrue();
      await Assert.That(asym.CreateKey("k-asym").IsSuccess).IsTrue();
      await Assert.That(Volatile.Read(ref reentrantReads)).IsEqualTo(1);
   }

   [Test]
   public async Task RestoreBinarySnapshotRejectsDuplicateOutOfOrderAndDestroyedWithMaterialEntries()
   {
      using var vault = new InMemorySecretVault();

      var dupVersions = BuildSecretSnapshot(
      [
         ("s/dup", 1u, false, false, "a"u8.ToArray()),
         ("s/dup", 1u, false, false, "b"u8.ToArray())
      ]);
      await Assert.That(vault.RestoreBinarySnapshot(dupVersions).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var descendingVersions = BuildSecretSnapshot(
      [
         ("s/desc", 2u, false, false, "a"u8.ToArray()),
         ("s/desc", 1u, false, false, "b"u8.ToArray())
      ]);
      await Assert.That(vault.RestoreBinarySnapshot(descendingVersions).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var destroyedWithBytes = BuildSecretSnapshot(
      [
         ("s/bad", 1u, false, true, "leaked"u8.ToArray())
      ]);
      await Assert.That(vault.RestoreBinarySnapshot(destroyedWithBytes).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var zeroVersion = BuildSecretSnapshot(
      [
         ("s/zero", 0u, false, false, "a"u8.ToArray())
      ]);
      await Assert.That(vault.RestoreBinarySnapshot(zeroVersion).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
   }

   private static byte[] BuildSecretSnapshot((string Name, uint Version, bool IsDeleted, bool IsDestroyed, byte[] Value)[] entries)
   {
      using var ms = new MemoryStream();
      Span<byte> buf4 = stackalloc byte[4];
      Span<byte> buf8 = stackalloc byte[8];

      BinaryPrimitives.WriteUInt32BigEndian(buf4, 0x53454356u);
      ms.Write(buf4);
      ms.WriteByte(2);
      BinaryPrimitives.WriteInt32BigEndian(buf4, entries.Length);
      ms.Write(buf4);

      foreach (var e in entries)
      {
         var nameBytes = Encoding.UTF8.GetBytes(e.Name);
         BinaryPrimitives.WriteInt32BigEndian(buf4, nameBytes.Length);
         ms.Write(buf4);
         ms.Write(nameBytes);
         BinaryPrimitives.WriteUInt32BigEndian(buf4, e.Version);
         ms.Write(buf4);
         BinaryPrimitives.WriteInt64BigEndian(buf8, DateTimeOffset.UnixEpoch.UtcTicks);
         ms.Write(buf8);
         ms.WriteByte(0);
         ms.WriteByte(e.IsDeleted ? (byte)1 : (byte)0);
         ms.WriteByte(e.IsDestroyed ? (byte)1 : (byte)0);
         BinaryPrimitives.WriteInt32BigEndian(buf4, 0);
         ms.Write(buf4);
         BinaryPrimitives.WriteInt32BigEndian(buf4, e.Value.Length);
         ms.Write(buf4);
         ms.Write(e.Value);
      }

      return ms.ToArray();
   }
}
