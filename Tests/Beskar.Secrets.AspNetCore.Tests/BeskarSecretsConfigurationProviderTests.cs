using System.Security.Cryptography;
using Beskar.Secrets.AspNetCore.Configuration;
using Beskar.Secrets.AspNetCore.Extensions;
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
