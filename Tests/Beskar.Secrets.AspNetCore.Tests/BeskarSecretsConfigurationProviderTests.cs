using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Secrets.AspNetCore.Configuration;
using Beskar.Secrets.AspNetCore.Extensions;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Vault;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.Configuration;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.AspNetCore.Tests;

public sealed class BeskarSecretsConfigurationProviderTests
{
   [Test]
   [MatrixDataSource]
   public async Task ConfigurationProviderMapsPrefixesStripsKeysAndReloadsDeterministically(
      [Matrix("", "app/", "app/payments/")] string prefix,
      [Matrix(false, true)] bool stripPrefix,
      [Matrix(false, true)] bool reloadOnChange)
   {
      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("app/payments/stripe", "sk_v1");
      await vault.SetUtf8Async("app/db/host", "pg.internal");
      await vault.SetUtf8Async("other/unrelated", "ignored");

      var normalizedPrefix = string.IsNullOrEmpty(prefix) ? null : prefix;
      var config = new ConfigurationBuilder()
         .AddBeskarSecrets(vault, prefix: normalizedPrefix, stripPrefix: stripPrefix, reloadOnChange: reloadOnChange)
         .Build();

      var reloadCount = 0;
      using var tokenSub = config.GetReloadToken().RegisterChangeCallback(_ => Interlocked.Increment(ref reloadCount), null);

      var expectedStripeKey = ComputeExpectedKey("app/payments/stripe", normalizedPrefix, stripPrefix);
      await Assert.That(config[expectedStripeKey]).IsEqualTo("sk_v1");
      await Assert.That(config[expectedStripeKey.ToUpperInvariant()]).IsEqualTo("sk_v1");

      if (normalizedPrefix is not null)
      {
         await Assert.That(config["other:unrelated"]).IsNull();
      }
      else
      {
         await Assert.That(config["other:unrelated"]).IsEqualTo("ignored");
      }

      await vault.SetUtf8Async("other/unrelated", "changed-outside-prefix");

      if (normalizedPrefix is not null)
      {
         await Assert.That(Volatile.Read(ref reloadCount)).IsEqualTo(0);
      }

      await vault.SetUtf8Async("app/payments/stripe", "sk_v2");

      if (reloadOnChange)
      {
         await Assert.That(config[expectedStripeKey]).IsEqualTo("sk_v2");
         await Assert.That(Volatile.Read(ref reloadCount)).IsGreaterThanOrEqualTo(1);
      }
      else
      {
         await Assert.That(config[expectedStripeKey]).IsEqualTo("sk_v1");
         await Assert.That(Volatile.Read(ref reloadCount)).IsEqualTo(0);
      }

      (config as IDisposable)?.Dispose();
      await vault.SetUtf8Async("app/payments/stripe", "sk_v3");
   }

   [Test]
   public async Task ConfigurationProviderHandlesDeleteUndeleteDestroyConcurrentMutationsAndGuards()
   {
      await Assert.That(() => new BeskarSecretsConfigurationProvider(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new ConfigurationBuilder().AddBeskarSecrets(null!)).Throws<ArgumentNullException>();

      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("svc/token", "t1");

      var config = new ConfigurationBuilder()
         .AddBeskarSecrets(vault, prefix: "svc/", stripPrefix: true, reloadOnChange: true)
         .Build();

      try
      {
         await Assert.That(config["token"]).IsEqualTo("t1");

         await vault.DeleteAsync("svc/token");
         await Assert.That(config["token"]).IsNull();

         await vault.UndeleteAsync("svc/token");
         await Assert.That(config["token"]).IsEqualTo("t1");

         await vault.DestroyAsync("svc/token");
         await Assert.That(config["token"]).IsNull();

         var tasks = Enumerable.Range(0, 16).Select(i => vault.SetUtf8Async($"svc/k{i}", $"v{i}").AsTask()).ToArray();
         await Task.WhenAll(tasks);

         for (var i = 0; i < 16; i++)
         {
            await Assert.That(config[$"k{i}"]).IsEqualTo($"v{i}");
         }
      }
      finally
      {
         (config as IDisposable)?.Dispose();
      }
   }

   [Test]
   public async Task ConfigurationProviderPopulatesAfterCompactedSyncedStartEnforcesPrefixBoundaryAndClearsOnDispose()
   {
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      var store = new InMemorySecretBackingStore();

      using var writerRing = new EpochSealingKeyRing(key, 1);
      using var readerRing = new EpochSealingKeyRing(key, 1);

      await using (var writer = new SyncedSecretVault(store, writerRing))
      {
         await writer.StartAsync();
         await writer.SetUtf8Async("payments/stripe", "sk_live_compacted");
         await writer.SetUtf8Async("payments-legacy/old", "legacy_excluded");
         await writer.CompactAsync();
      }

      await using var coldNode = new SyncedSecretVault(store, readerRing);
      var config = new ConfigurationBuilder()
         .AddBeskarSecrets(coldNode, prefix: "payments", stripPrefix: true, reloadOnChange: true)
         .Build();

      await Assert.That(config["stripe"]).IsNull();

      await coldNode.StartAsync();

      await Assert.That(config["stripe"]).IsEqualTo("sk_live_compacted");
      await Assert.That(config["-legacy:old"]).IsNull();
      await Assert.That(config["payments-legacy:old"]).IsNull();

      (config as IDisposable)?.Dispose();
      await Assert.That(config["stripe"]).IsNull();
   }

   [Test]
   public async Task ConfigurationProviderUpdatesSingleChangedKeyIncrementallyWithoutFullVaultScan()
   {
      using var innerVault = new InMemorySecretVault();

      for (var i = 0; i < 20; i++)
      {
         await innerVault.SetUtf8Async($"svc/k{i}", $"v-{i}");
      }

      var countingVault = new CountingVaultProxy(innerVault);
      var config = new ConfigurationBuilder()
         .AddBeskarSecrets(countingVault, prefix: "svc/", stripPrefix: true, reloadOnChange: true)
         .Build();

      try
      {
         await Assert.That(countingVault.ListNamesCalls).IsEqualTo(1);
         await Assert.That(countingVault.GetCalls).IsEqualTo(20);
         await Assert.That(config["k5"]).IsEqualTo("v-5");

         await innerVault.SetUtf8Async("svc/k5", "v-5-rotated");
         await Assert.That(config["k5"]).IsEqualTo("v-5-rotated");
         await Assert.That(countingVault.ListNamesCalls).IsEqualTo(1);
         await Assert.That(countingVault.GetCalls).IsEqualTo(21);

         await innerVault.DeleteAsync("svc/k5");
         await Assert.That(config["k5"]).IsNull();
         await Assert.That(countingVault.ListNamesCalls).IsEqualTo(1);
         await Assert.That(countingVault.GetCalls).IsEqualTo(21);
      }
      finally
      {
         (config as IDisposable)?.Dispose();
      }
   }

   [Test]
   public async Task ConfigurationProviderHydratesOnSealedFileVaultUnsealAndPurgesPlaintextOnSeal()
   {
      var vaultPath = Path.Combine(Path.GetTempPath(), $"beskar_cfg_seal_{Guid.NewGuid():N}.bskv");

      try
      {
         using (var initVault = new SealedFileVault(new SealedFileVaultOptions { FilePath = vaultPath, PassphraseIterations = 10_000 }))
         {
            await Assert.That(initVault.InitializeWithPassphrase("strong-passphrase").IsSuccess).IsTrue();
            await Assert.That((await initVault.SetUtf8Async("db/password", "TOP_SECRET_DB_PASS")).IsSuccess).IsTrue();
         }

         using var vault = new SealedFileVault(new SealedFileVaultOptions { FilePath = vaultPath, PassphraseIterations = 10_000 });
         var config = new ConfigurationBuilder()
            .AddBeskarSecrets(vault, reloadOnChange: true)
            .Build();

         try
         {
            await Assert.That(config["db:password"]).IsNull();

            await Assert.That(vault.UnsealWithPassphrase("strong-passphrase").IsSuccess).IsTrue();
            await Assert.That(config["db:password"]).IsEqualTo("TOP_SECRET_DB_PASS");

            vault.Seal();
            await Assert.That(config["db:password"]).IsNull();

            await Assert.That(vault.UnsealWithPassphrase("strong-passphrase").IsSuccess).IsTrue();
            await Assert.That(config["db:password"]).IsEqualTo("TOP_SECRET_DB_PASS");
         }
         finally
         {
            (config as IDisposable)?.Dispose();
         }
      }
      finally
      {
         if (File.Exists(vaultPath))
         {
            File.Delete(vaultPath);
         }

         if (File.Exists(vaultPath + ".bak"))
         {
            File.Delete(vaultPath + ".bak");
         }
      }
   }

   [Test]
   public async Task ConfigurationProviderRetainsActiveSecretWhenHistoricalVersionIsDestroyed()
   {
      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("payments/stripe", "v1_old");
      await vault.SetUtf8Async("payments/stripe", "v2_active");

      var config = new ConfigurationBuilder()
         .AddBeskarSecrets(vault, reloadOnChange: true)
         .Build();

      try
      {
         await Assert.That(config["payments:stripe"]).IsEqualTo("v2_active");

         await Assert.That((await vault.DestroyAsync("payments/stripe", version: 1)).IsSuccess).IsTrue();
         await Assert.That(config["payments:stripe"]).IsEqualTo("v2_active");

         await Assert.That((await vault.DestroyAsync("payments/stripe", version: 2)).IsSuccess).IsTrue();
         await Assert.That(config["payments:stripe"]).IsNull();
      }
      finally
      {
         (config as IDisposable)?.Dispose();
      }
   }

   [Test]
   public async Task ConfigurationProviderRetainsSurvivingSecretWhenCaseCollidingSecretIsDeleted()
   {
      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("svc/token", "lower_val");
      await vault.SetUtf8Async("svc/TOKEN", "upper_val");

      var config = new ConfigurationBuilder()
         .AddBeskarSecrets(vault, prefix: "svc/", stripPrefix: true, reloadOnChange: true)
         .Build();

      try
      {
         await Assert.That(config["token"]).IsNotNull();

         await Assert.That((await vault.DeleteAsync("svc/TOKEN")).IsSuccess).IsTrue();
         await Assert.That(config["token"]).IsEqualTo("lower_val");

         await Assert.That((await vault.DeleteAsync("svc/token")).IsSuccess).IsTrue();
         await Assert.That(config["token"]).IsNull();
      }
      finally
      {
         (config as IDisposable)?.Dispose();
      }
   }

   private sealed class CountingVaultProxy : ISecretVault
   {
      private readonly ISecretVault _inner;
      private int _listNamesCalls;
      private int _getCalls;

      public CountingVaultProxy(ISecretVault inner)
      {
         _inner = inner;
      }

      public int ListNamesCalls => Volatile.Read(ref _listNamesCalls);

      public int GetCalls => Volatile.Read(ref _getCalls);

      public ValueTask<Result<SecretEntry, SecretError>> GetAsync(string name, uint? version = null, CancellationToken ct = default)
      {
         Interlocked.Increment(ref _getCalls);
         return _inner.GetAsync(name, version, ct);
      }

      public ValueTask<Result<SecretEntry, SecretError>> GetHistoricalForDecryptionAsync(string name, uint version, CancellationToken ct = default)
         => _inner.GetHistoricalForDecryptionAsync(name, version, ct);

      public ValueTask<Result<SecretMetadata, SecretError>> SetAsync(string name, ReadOnlyMemory<byte> value, SecretPutOptions options = default, CancellationToken ct = default)
         => _inner.SetAsync(name, value, options, ct);

      public ValueTask<VoidResult<SecretError>> DeleteAsync(string name, CancellationToken ct = default)
         => _inner.DeleteAsync(name, ct);

      public ValueTask<VoidResult<SecretError>> UndeleteAsync(string name, CancellationToken ct = default)
         => _inner.UndeleteAsync(name, ct);

      public ValueTask<VoidResult<SecretError>> DestroyAsync(string name, uint? version = null, CancellationToken ct = default)
         => _inner.DestroyAsync(name, version, ct);

      public ValueTask<Result<SecretMetadata, SecretError>> GetMetadataAsync(string name, CancellationToken ct = default)
         => _inner.GetMetadataAsync(name, ct);

      public ValueTask<Result<IReadOnlyList<SecretMetadata>, SecretError>> GetVersionsAsync(string name, CancellationToken ct = default)
         => _inner.GetVersionsAsync(name, ct);

      public ValueTask<Result<IReadOnlyList<string>, SecretError>> ListNamesAsync(string? prefix = null, CancellationToken ct = default)
      {
         Interlocked.Increment(ref _listNamesCalls);
         return _inner.ListNamesAsync(prefix, ct);
      }

      public IDisposable Subscribe(ISecretChangeObserver observer)
         => _inner.Subscribe(observer);

      public void Dispose()
      {
      }
   }

   private static string ComputeExpectedKey(string secretName, string? prefix, bool stripPrefix)
   {
      var key = secretName;

      if (stripPrefix && !string.IsNullOrEmpty(prefix) && key.StartsWith(prefix, StringComparison.Ordinal))
      {
         key = key[prefix.Length..];
      }

      return key.Trim('/').Replace("/", ":", StringComparison.Ordinal);
   }
}
