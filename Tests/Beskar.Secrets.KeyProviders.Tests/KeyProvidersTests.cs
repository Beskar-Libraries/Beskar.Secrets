using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Text.Json;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.KeyProviders.Enums;
using Beskar.Secrets.KeyProviders.Protocols;
using Beskar.Secrets.KeyProviders.Providers;
using Beskar.Secrets.KeyProviders.Tests.Support;

namespace Beskar.Secrets.KeyProviders.Tests;

public sealed class KeyProvidersTests
{
   [Test]
   public async Task AutoUnsealFailsClosedByDefaultAndSerializesConcurrentFirstBoot()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-autounseal-{Guid.NewGuid():N}");
      Directory.CreateDirectory(tempDir);

      try
      {
         var blobPath = Path.Combine(tempDir, "cluster-root.sealed");
         using var wrapper = new PassphraseKeyWrappingProvider("cluster-kek", iterations: 1_000);

         var defaultClusterProvider = new AutoUnsealRootKeyProvider(blobPath, wrapper);
         var missingResult = await defaultClusterProvider.LoadRootKeyAsync();

         await Assert.That(missingResult.Failed).IsTrue();
         await Assert.That(missingResult.Error.Code).IsEqualTo(SecretErrorCode.NotFound);
         await Assert.That(File.Exists(blobPath)).IsFalse();

         var tasks = new Task<Result<SecretLease, SecretError>>[8];

         for (var i = 0; i < tasks.Length; i++)
         {
            var provider = AutoUnsealRootKeyProvider.OpenOrCreateSingleNode(blobPath, wrapper);
            tasks[i] = Task.Run(async () => await provider.LoadRootKeyAsync());
         }

         var results = await Task.WhenAll(tasks);

         try
         {
            for (var i = 0; i < results.Length; i++)
            {
               await Assert.That(results[i].IsSuccess).IsTrue();
               await Assert.That(results[i].Success!.Length).IsEqualTo(32);
            }

            var baseline = results[0].Success!;

            for (var i = 1; i < results.Length; i++)
            {
               await Assert.That(baseline.FixedTimeEquals(results[i].Success!)).IsTrue();
            }

            var workerProvider = AutoUnsealRootKeyProvider.OpenExisting(blobPath, wrapper);
            using var workerKey = (await workerProvider.LoadRootKeyAsync()).Success!;
            await Assert.That(baseline.FixedTimeEquals(workerKey)).IsTrue();

            var composite = new CompositeRootKeyProvider(
            [
               AutoUnsealRootKeyProvider.OpenExisting(Path.Combine(tempDir, "missing.sealed"), wrapper),
               workerProvider
            ]);

            using var fallbackKey = (await composite.LoadRootKeyAsync()).Success!;
            await Assert.That(baseline.FixedTimeEquals(fallbackKey)).IsTrue();
         }
         finally
         {
            for (var i = 0; i < results.Length; i++)
            {
               if (results[i].IsSuccess)
               {
                  results[i].Success!.Dispose();
               }
            }
         }
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task PassphraseKeyWrapperEnforcesIterationBoundsAndRejectsWrongPassphrase()
   {
      using var key = SecretLease.CreateRandom(32);
      using var goodWrapper = new PassphraseKeyWrappingProvider("strong-pass", iterations: 1_000);
      using var wrongWrapper = new PassphraseKeyWrappingProvider("wrong-pass", iterations: 1_000);

      var wrapped = (await goodWrapper.WrapKeyAsync(key.AsMemory())).Success!;
      using var unwrapped = (await goodWrapper.UnwrapKeyAsync(wrapped)).Success!;
      await Assert.That(unwrapped.FixedTimeEquals(key)).IsTrue();

      var wrongRes = await wrongWrapper.UnwrapKeyAsync(wrapped);
      await Assert.That(wrongRes.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);

      var dosBlob = wrapped.ToArray();
      BinaryPrimitives.WriteInt32BigEndian(dosBlob.AsSpan(5, 4), int.MaxValue);
      var dosRes = await goodWrapper.UnwrapKeyAsync(dosBlob);
      await Assert.That(dosRes.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
   }

   [Test]
   public async Task WindowsDpapiKeyWrapperRoundtripsAndChecksEntropyOnWindows()
   {
      if (!OperatingSystem.IsWindows())
      {
         return;
      }

      using var key = SecretLease.CreateRandom(32);
      using var wrapperA = new WindowsDpapiKeyWrappingProvider(DpapiScope.CurrentUser, "entropy-a"u8);
      using var wrapperB = new WindowsDpapiKeyWrappingProvider(DpapiScope.CurrentUser, "entropy-b"u8);

      var wrapped = (await wrapperA.WrapKeyAsync(key.AsMemory())).Success!;
      using var unwrapped = (await wrapperA.UnwrapKeyAsync(wrapped)).Success!;
      await Assert.That(unwrapped.FixedTimeEquals(key)).IsTrue();

      var wrongEntropy = await wrapperB.UnwrapKeyAsync(wrapped);
      await Assert.That(wrongEntropy.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
   }

   [Test]
   public async Task HttpKmsProtocolsRoundtripVaultTransitAzureKeyVaultAndAwsKms()
   {
      using var rootKey = SecretLease.CreateRandom(32);

      var vaultMap = new Dictionary<string, string>(StringComparer.Ordinal);
      using var vaultHandler = new StubKmsHttpMessageHandler((req, body) =>
      {
         using var doc = JsonDocument.Parse(body);

         if (req.RequestUri!.AbsolutePath.Contains("/encrypt/", StringComparison.Ordinal))
         {
            var pt = doc.RootElement.GetProperty("plaintext").GetString()!;
            var ct = $"vault:v1:{pt}";
            vaultMap[ct] = pt;
            return (HttpStatusCode.OK, $"{{\"request_id\":\"r1\",\"data\":{{\"ciphertext\":\"{ct}\"}}}}");
         }

         var inCt = doc.RootElement.GetProperty("ciphertext").GetString()!;
         return (HttpStatusCode.OK, $"{{\"data\":{{\"plaintext\":\"{vaultMap[inCt]}\"}}}}");
      });

      using var vaultHttp = new HttpClient(vaultHandler);
      var vaultWrapper = new HttpKmsKeyWrappingProvider(
         vaultHttp,
         new VaultTransitKmsProtocol(new Uri("https://vault.local"), "beskar-root"),
         (req, _) =>
         {
            req.Headers.Add("X-Vault-Token", "hvs.test");
            return ValueTask.CompletedTask;
         });

      var vaultBlob = (await vaultWrapper.WrapKeyAsync(rootKey.AsMemory())).Success!;
      using var vaultUnwrapped = (await vaultWrapper.UnwrapKeyAsync(vaultBlob)).Success!;
      await Assert.That(vaultUnwrapped.FixedTimeEquals(rootKey)).IsTrue();
      await Assert.That(vaultHandler.LastAuthHeader).IsEqualTo("hvs.test");

      using var akvHandler = new StubKmsHttpMessageHandler((req, body) =>
      {
         using var doc = JsonDocument.Parse(body);
         var val = doc.RootElement.GetProperty("value").GetString()!;
         var raw = Base64Url.DecodeFromChars(val);

         for (var i = 0; i < raw.Length; i++)
         {
            raw[i] ^= 0x5A;
         }

         var encoded = Base64Url.EncodeToString(raw);
         return (HttpStatusCode.OK, $"{{\"kid\":\"https://akv.local/keys/k/v1\",\"value\":\"{encoded}\"}}");
      });

      using var akvHttp = new HttpClient(akvHandler);
      var akvWrapper = new HttpKmsKeyWrappingProvider(
         akvHttp,
         new AzureKeyVaultKmsProtocol(new Uri("https://akv.local"), "beskar-root", "v1"));

      var akvBlob = (await akvWrapper.WrapKeyAsync(rootKey.AsMemory())).Success!;
      using var akvUnwrapped = (await akvWrapper.UnwrapKeyAsync(akvBlob)).Success!;
      await Assert.That(akvUnwrapped.FixedTimeEquals(rootKey)).IsTrue();

      using var awsHandler = new StubKmsHttpMessageHandler((req, body) =>
      {
         using var doc = JsonDocument.Parse(body);
         var target = req.Headers.GetValues("X-Amz-Target").Single();

         if (target == "TrentService.Encrypt")
         {
            var pt = doc.RootElement.GetProperty("Plaintext").GetString()!;
            return (HttpStatusCode.OK, $"{{\"KeyId\":\"arn:aws:kms:eu-central-1:123:key/1\",\"CiphertextBlob\":\"{pt}\"}}");
         }

         var blob = doc.RootElement.GetProperty("CiphertextBlob").GetString()!;
         return (HttpStatusCode.OK, $"{{\"KeyId\":\"arn:aws:kms:eu-central-1:123:key/1\",\"Plaintext\":\"{blob}\"}}");
      });

      using var awsHttp = new HttpClient(awsHandler);
      var awsWrapper = new HttpKmsKeyWrappingProvider(
         awsHttp,
         new AwsKmsRestProtocol(new Uri("https://kms.eu-central-1.amazonaws.com"), "arn:aws:kms:eu-central-1:123:key/1"));

      var awsBlob = (await awsWrapper.WrapKeyAsync(rootKey.AsMemory())).Success!;
      using var awsUnwrapped = (await awsWrapper.UnwrapKeyAsync(awsBlob)).Success!;
      await Assert.That(awsUnwrapped.FixedTimeEquals(rootKey)).IsTrue();
   }
}
