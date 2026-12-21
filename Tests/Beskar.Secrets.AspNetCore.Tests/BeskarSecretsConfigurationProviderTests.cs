using Beskar.Secrets.AspNetCore.Configuration;
using Beskar.Secrets.AspNetCore.Extensions;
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
