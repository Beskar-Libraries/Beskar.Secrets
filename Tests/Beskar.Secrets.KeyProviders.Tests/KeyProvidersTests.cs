using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.KeyProviders.Interfaces;
using Beskar.Secrets.KeyProviders.Protocols;
using Beskar.Secrets.KeyProviders.Providers;
using Beskar.Secrets.KeyProviders.Tests.Support;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.KeyProviders.Tests;

public sealed class KeyProvidersTests
{
   [Test]
   public async Task AutoUnsealFailsClosedByDefaultSerializesConcurrentFirstBootsAndRejectsWrongLengths()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-autounseal-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var blobPath = Path.Combine(dir, "root.sealed");

      try
      {
         using var wrapper = new PassphraseKeyWrappingProvider("cluster-kms-pass", iterations: 1_000);
         await Assert.That(() => new AutoUnsealRootKeyProvider("", wrapper)).Throws<ArgumentException>();
         await Assert.That(() => new AutoUnsealRootKeyProvider(blobPath, null!)).Throws<ArgumentNullException>();

         var failClosed = AutoUnsealRootKeyProvider.OpenExisting(blobPath, wrapper);
         await Assert.That((await failClosed.LoadRootKeyAsync()).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
         await Assert.That(File.Exists(blobPath)).IsFalse();

         var bootstrap = AutoUnsealRootKeyProvider.OpenOrCreateSingleNode(blobPath, wrapper);
         var tasks = Enumerable.Range(0, 8).Select(_ => bootstrap.LoadRootKeyAsync().AsTask()).ToArray();
         var results = await Task.WhenAll(tasks);

         byte[]? canonical = null;

         for (var i = 0; i < results.Length; i++)
         {
            await Assert.That(results[i].IsSuccess).IsTrue();
            using var lease = results[i].Success!;
            await Assert.That(lease.Length).IsEqualTo(32);

            if (canonical is null)
            {
               canonical = lease.AsSpan().ToArray();
            }
            else
            {
               await Assert.That(lease.FixedTimeEquals(canonical)).IsTrue();
            }
         }

         await Assert.That(File.Exists($"{blobPath}.init.lock")).IsFalse();

         using var reloaded = (await failClosed.LoadRootKeyAsync()).Success!;
         await Assert.That(reloaded.FixedTimeEquals(canonical!)).IsTrue();

         using var wrongWrapper = new PassphraseKeyWrappingProvider("wrong-pass", iterations: 1_000);
         var wrongProvider = AutoUnsealRootKeyProvider.OpenExisting(blobPath, wrongWrapper);
         await Assert.That((await wrongProvider.LoadRootKeyAsync()).Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);

         var badLenPath = Path.Combine(dir, "badlen.sealed");
         var shortBlob = (await wrapper.WrapKeyAsync(new byte[16])).Success!;
         await File.WriteAllBytesAsync(badLenPath, shortBlob);
         var badLenProvider = AutoUnsealRootKeyProvider.OpenExisting(badLenPath, wrapper);
         await Assert.That((await badLenProvider.LoadRootKeyAsync()).Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
      }
      finally
      {
         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }
   }

   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(2)]
   [Arguments(-1)]
   public async Task CompositeRootKeyProviderEvaluatesChainInOrderAndFailsClosedWhenAllFail(int succeedingIndex)
   {
      await Assert.That(() => new CompositeRootKeyProvider(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new CompositeRootKeyProvider([])).Throws<ArgumentException>();
      await Assert.That(() => new CompositeRootKeyProvider([null!])).Throws<ArgumentNullException>();

      var expectedKey = new byte[32];
      RandomNumberGenerator.Fill(expectedKey);

      var callCounts = new int[3];
      var providers = new IRootKeyProvider[3];

      for (var i = 0; i < 3; i++)
      {
         var idx = i;
         providers[i] = new DelegateRootKeyProvider(() =>
         {
            callCounts[idx]++;
            return idx == succeedingIndex
               ? new Result<SecretLease, SecretError>(SecretLease.CopyFrom(expectedKey))
               : new Result<SecretLease, SecretError>(SecretError.NotFound($"provider-{idx}"));
         });
      }

      var composite = new CompositeRootKeyProvider(providers);
      var result = await composite.LoadRootKeyAsync();

      if (succeedingIndex >= 0)
      {
         await Assert.That(result.IsSuccess).IsTrue();
         using var lease = result.Success!;
         await Assert.That(lease.FixedTimeEquals(expectedKey)).IsTrue();

         for (var i = 0; i < 3; i++)
         {
            await Assert.That(callCounts[i]).IsEqualTo(i <= succeedingIndex ? 1 : 0);
         }
      }
      else
      {
         await Assert.That(result.Failed).IsTrue();
         await Assert.That(result.Error.Code).IsEqualTo(SecretErrorCode.NotFound);
         await Assert.That(callCounts.SequenceEqual([1, 1, 1])).IsTrue();
      }
   }

   [Test]
   [MatrixDataSource]
   public async Task HttpKmsProtocolsRoundtripWrapAndUnwrapAcrossAllThreeCloudBackendsAndKeySizes(
      [Matrix("vault", "azure", "aws")] string protocolKind,
      [Matrix(16, 32, 64, 128)] int keyLength)
   {
      var originalKey = new byte[keyLength];
      RandomNumberGenerator.Fill(originalKey);

      IHttpKmsProtocol protocol = protocolKind switch
      {
         "vault" => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "beskar-root", "transit"),
         "azure" => new AzureKeyVaultKmsProtocol(new Uri("https://beskar.vault.azure.net"), "root-kek", "v1"),
         "aws" => new AwsKmsRestProtocol(new Uri("https://kms.eu-central-1.amazonaws.com"), "alias/beskar-root"),
         _ => throw new InvalidOperationException()
      };

      var store = new Dictionary<string, byte[]>(StringComparer.Ordinal);
      using var handler = new StubKmsHttpMessageHandler((req, body) =>
      {
         using var doc = JsonDocument.Parse(body);

         if (protocolKind == "vault")
         {
            if (req.RequestUri!.AbsolutePath.Contains("/encrypt/", StringComparison.Ordinal))
            {
               var plain = Convert.FromBase64String(doc.RootElement.GetProperty("plaintext").GetString()!);
               var token = $"vault:v1:{Convert.ToBase64String(plain)}";
               store[token] = plain;
               return (HttpStatusCode.OK, $"{{\"request_id\":\"1\",\"data\":{{\"other\":1,\"ciphertext\":\"{token}\"}}}}");
            }

            var ct = doc.RootElement.GetProperty("ciphertext").GetString()!;
            return (HttpStatusCode.OK, $"{{\"data\":{{\"meta\":true,\"plaintext\":\"{Convert.ToBase64String(store[ct])}\"}}}}");
         }

         if (protocolKind == "azure")
         {
            if (req.RequestUri!.AbsolutePath.EndsWith("/wrapkey", StringComparison.Ordinal))
            {
               var plain = Base64Url.DecodeFromChars(doc.RootElement.GetProperty("value").GetString()!);
               var wrapped = Base64Url.EncodeToString(plain);
               store[wrapped] = plain;
               return (HttpStatusCode.OK, $"{{\"kid\":\"k1\",\"value\":\"{wrapped}\"}}");
            }

            var val = doc.RootElement.GetProperty("value").GetString()!;
            return (HttpStatusCode.OK, $"{{\"kid\":\"k1\",\"value\":\"{Base64Url.EncodeToString(store[val])}\"}}");
         }

         var target = req.Headers.GetValues("X-Amz-Target").Single();

         if (target == "TrentService.Encrypt")
         {
            var plain = Convert.FromBase64String(doc.RootElement.GetProperty("Plaintext").GetString()!);
            var blob = Convert.ToBase64String(plain);
            store[blob] = plain;
            return (HttpStatusCode.OK, $"{{\"KeyId\":\"k\",\"CiphertextBlob\":\"{blob}\"}}");
         }

         var cipher = doc.RootElement.GetProperty("CiphertextBlob").GetString()!;
         return (HttpStatusCode.OK, $"{{\"KeyId\":\"k\",\"Plaintext\":\"{Convert.ToBase64String(store[cipher])}\"}}");
      });

      using var client = new HttpClient(handler);
      var provider = new HttpKmsKeyWrappingProvider(
         client,
         protocol,
         static (req, _) =>
         {
            req.Headers.TryAddWithoutValidation("X-Vault-Token", "test-auth-token");
            return ValueTask.CompletedTask;
         });

      var wrapRes = await provider.WrapKeyAsync(originalKey);
      await Assert.That(wrapRes.IsSuccess).IsTrue();
      await Assert.That(handler.LastAuthHeader).IsEqualTo("test-auth-token");

      var unwrapRes = await provider.UnwrapKeyAsync(wrapRes.Success!);
      await Assert.That(unwrapRes.IsSuccess).IsTrue();
      using var unwrapped = unwrapRes.Success!;
      await Assert.That(unwrapped.FixedTimeEquals(originalKey)).IsTrue();
      await Assert.That(handler.RequestCount).IsEqualTo(2);
   }

   [Test]
   [MatrixDataSource]
   public async Task HttpKmsProviderMapsHttpErrorStatusCodesCleanlyOnWrapAndUnwrap(
      [Matrix(HttpStatusCode.BadRequest, HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden, HttpStatusCode.TooManyRequests, HttpStatusCode.InternalServerError, HttpStatusCode.ServiceUnavailable)] HttpStatusCode status)
   {
      using var handler = new StubKmsHttpMessageHandler((_, _) => (status, "{\"error\":\"denied\"}"));
      using var client = new HttpClient(handler);
      var protocol = new VaultTransitKmsProtocol(new Uri("https://vault.internal"), "k");
      var provider = new HttpKmsKeyWrappingProvider(client, protocol);

      var wrap = await provider.WrapKeyAsync(new byte[32]);
      var unwrap = await provider.UnwrapKeyAsync("vault:v1:abc"u8.ToArray());

      await Assert.That(wrap.Failed).IsTrue();
      await Assert.That(wrap.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
      await Assert.That(unwrap.Failed).IsTrue();
      await Assert.That(unwrap.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
      await Assert.That((await provider.WrapKeyAsync(ReadOnlyMemory<byte>.Empty)).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That((await provider.UnwrapKeyAsync(ReadOnlyMemory<byte>.Empty)).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
   }

   [Test]
   [MatrixDataSource]
   public async Task HttpKmsProtocolsRejectMalformedAndAttackResponsesFailClosed(
      [Matrix("vault", "azure", "aws")] string protocolKind,
      [Matrix("notJson", "emptyObj", "arrayJson", "emptyString", "wrongType", "invalidBase64", "missingField")] string payloadKind)
   {
      IHttpKmsProtocol protocol = protocolKind switch
      {
         "vault" => new VaultTransitKmsProtocol(new Uri("https://vault.internal"), "k"),
         "azure" => new AzureKeyVaultKmsProtocol(new Uri("https://vault.azure.net"), "k", "v1"),
         "aws" => new AwsKmsRestProtocol(new Uri("https://kms.us-east-1.amazonaws.com"), "alias/k"),
         _ => throw new InvalidOperationException()
      };

      var badJson = payloadKind switch
      {
         "notJson" => "{broken-json",
         "emptyObj" => "{}",
         "arrayJson" => "[1,2,3]",
         "emptyString" => protocolKind switch
         {
            "vault" => "{\"data\":{\"ciphertext\":\"\",\"plaintext\":\"\"}}",
            "azure" => "{\"value\":\"\"}",
            _ => "{\"CiphertextBlob\":\"\",\"Plaintext\":\"\"}"
         },
         "wrongType" => protocolKind switch
         {
            "vault" => "{\"data\":{\"ciphertext\":123,\"plaintext\":true}}",
            "azure" => "{\"value\":123}",
            _ => "{\"CiphertextBlob\":123,\"Plaintext\":false}"
         },
         "invalidBase64" => protocolKind switch
         {
            "vault" => "{\"data\":{\"plaintext\":\"!!!not-base64!!!\"}}",
            "azure" => "{\"value\":\"!!!not-b64url!!!\"}",
            _ => "{\"CiphertextBlob\":\"!!!\",\"Plaintext\":\"!!!\"}"
         },
         "missingField" => "{\"data\":{\"other\":\"val\"},\"unrelated\":42}",
         _ => "{}"
      };

      var bytes = Encoding.UTF8.GetBytes(badJson);
      var unwrapResult = protocol.ParseUnwrapResponse(bytes);
      await Assert.That(unwrapResult.Failed).IsTrue();
      await Assert.That(unwrapResult.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);

      if (payloadKind != "invalidBase64" || protocolKind != "vault")
      {
         var wrapResult = protocol.ParseWrapResponse(bytes);
         await Assert.That(wrapResult.Failed).IsTrue();
         await Assert.That(wrapResult.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
      }
   }

   [Test]
   public async Task HttpKmsProtocolsHandleEscapedJsonBase64StringsAndValidateConstructorArgs()
   {
      var raw = new byte[32];
      RandomNumberGenerator.Fill(raw);
      var b64Escaped = Convert.ToBase64String(raw).Replace("/", "\\/", StringComparison.Ordinal).Replace("+", "\\u002B", StringComparison.Ordinal);
      var b64UrlEscaped = Base64Url.EncodeToString(raw);
      b64UrlEscaped = $"\\u{((int)b64UrlEscaped[0]):X4}{b64UrlEscaped[1..]}";

      var vault = new VaultTransitKmsProtocol(new Uri("https://vault.internal"), "k");
      var azure = new AzureKeyVaultKmsProtocol(new Uri("https://vault.azure.net"), "k", "v1");
      var aws = new AwsKmsRestProtocol(new Uri("https://kms.us-east-1.amazonaws.com"), "alias/k");

      using var vUnwrap = vault.ParseUnwrapResponse(Encoding.UTF8.GetBytes($"{{\"data\":{{\"plaintext\":\"{b64Escaped}\"}}}}")).Success!;
      using var azUnwrap = azure.ParseUnwrapResponse(Encoding.UTF8.GetBytes($"{{\"value\":\"{b64UrlEscaped}\"}}")).Success!;
      using var awsUnwrap = aws.ParseUnwrapResponse(Encoding.UTF8.GetBytes($"{{\"Plaintext\":\"{b64Escaped}\"}}")).Success!;

      await Assert.That(vUnwrap.FixedTimeEquals(raw)).IsTrue();
      await Assert.That(azUnwrap.FixedTimeEquals(raw)).IsTrue();
      await Assert.That(awsUnwrap.FixedTimeEquals(raw)).IsTrue();
      await Assert.That(azure.ParseWrapResponse(Encoding.UTF8.GetBytes($"{{\"value\":\"{b64UrlEscaped}\"}}")).Success!.SequenceEqual(raw)).IsTrue();

      await Assert.That(() => new VaultTransitKmsProtocol(null!, "k")).Throws<ArgumentNullException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://v"), "")).Throws<ArgumentException>();
      await Assert.That(() => new AzureKeyVaultKmsProtocol(null!, "k", "v1")).Throws<ArgumentNullException>();
      await Assert.That(() => new AzureKeyVaultKmsProtocol(new Uri("https://a"), "k", "")).Throws<ArgumentException>();
      await Assert.That(() => new AwsKmsRestProtocol(null!, "k")).Throws<ArgumentNullException>();
      await Assert.That(() => new AwsKmsRestProtocol(new Uri("https://a"), "")).Throws<ArgumentException>();
      await Assert.That(() => new HttpKmsKeyWrappingProvider(null!, vault)).Throws<ArgumentNullException>();
      await Assert.That(() => new HttpKmsKeyWrappingProvider(new HttpClient(), null!)).Throws<ArgumentNullException>();
   }

   [Test]
   [Arguments(32)]
   [Arguments(64)]
   public async Task HttpKmsProtocolsEncodeBase64PlusHeavyKeysWithoutOverflowOrEscaping(int keyLength)
   {
      var key = new byte[keyLength];

      for (var i = 0; i < key.Length; i++)
      {
         key[i] = (i % 3) switch
         {
            0 => 0xFB,
            1 => 0xEF,
            _ => 0xBE
         };
      }

      var vault = new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "beskar-root");
      var aws = new AwsKmsRestProtocol(new Uri("https://kms.eu-central-1.amazonaws.com"), "alias/beskar-root");
      var azure = new AzureKeyVaultKmsProtocol(new Uri("https://beskar.vault.azure.net"), "root-kek", "v1");

      using var vaultReq = vault.CreateWrapRequest(key);
      var vaultBody = await vaultReq.Content!.ReadAsStringAsync();
      await Assert.That(vaultBody.Contains("\\u002B", StringComparison.Ordinal)).IsFalse();
      using var vaultDoc = JsonDocument.Parse(vaultBody);
      await Assert.That(Convert.FromBase64String(vaultDoc.RootElement.GetProperty("plaintext").GetString()!).SequenceEqual(key)).IsTrue();

      using var awsReq = aws.CreateWrapRequest(key);
      var awsBody = await awsReq.Content!.ReadAsStringAsync();
      await Assert.That(awsBody.Contains("\\u002B", StringComparison.Ordinal)).IsFalse();
      using var awsDoc = JsonDocument.Parse(awsBody);
      await Assert.That(Convert.FromBase64String(awsDoc.RootElement.GetProperty("Plaintext").GetString()!).SequenceEqual(key)).IsTrue();

      using var azureReq = azure.CreateWrapRequest(key);
      var azureBody = await azureReq.Content!.ReadAsStringAsync();
      using var azureDoc = JsonDocument.Parse(azureBody);
      await Assert.That(Base64Url.DecodeFromChars(azureDoc.RootElement.GetProperty("value").GetString()!).SequenceEqual(key)).IsTrue();
   }

   [Test]
   public async Task HttpKmsProtocolsEnforceHttpsByDefaultAndSanitizeVaultTransitMount()
   {
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("http://vault.internal:8200"), "beskar-root")).Throws<ArgumentException>();
      await Assert.That(() => new AwsKmsRestProtocol(new Uri("http://kms.local:4566"), "alias/beskar-root")).Throws<ArgumentException>();
      await Assert.That(() => new AzureKeyVaultKmsProtocol(new Uri("http://vault.local:8443"), "root-kek", "v1")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("ftp://vault.internal"), "beskar-root")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "beskar-root", "../sys/raw")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "beskar-root", "transit//evil")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "beskar-root", "transit?x=1")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("ftp://vault.internal"), "beskar-root", allowInsecureHttp: true)).Throws<ArgumentException>();

      var devVault = new VaultTransitKmsProtocol(new Uri("http://127.0.0.1:8200"), "beskar-root", "nested/transit", allowInsecureHttp: true);
      using var devReq = devVault.CreateWrapRequest(new byte[32]);
      await Assert.That(devReq.RequestUri!.AbsoluteUri).IsEqualTo("http://127.0.0.1:8200/v1/nested/transit/encrypt/beskar-root");

      var devAws = new AwsKmsRestProtocol(new Uri("http://127.0.0.1:4566"), "alias/dev", allowInsecureHttp: true);
      using var devAwsReq = devAws.CreateWrapRequest(new byte[32]);
      await Assert.That(devAwsReq.RequestUri!.AbsoluteUri).IsEqualTo("http://127.0.0.1:4566/");

      var devAzure = new AzureKeyVaultKmsProtocol(new Uri("http://127.0.0.1:8443"), "k", "v1", allowInsecureHttp: true);
      using var devAzureReq = devAzure.CreateWrapRequest(new byte[32]);
      await Assert.That(devAzureReq.RequestUri!.Scheme).IsEqualTo("http");
   }

   [Test]
   public async Task HttpKmsProviderMapsTransportFailuresAndRejectsOversizedResponses()
   {
      var protocol = new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "beskar-root");

      using var failingHandler = new ThrowingHttpMessageHandler(() => new HttpRequestException("connection refused"));
      using var failingClient = new HttpClient(failingHandler);
      var failingProvider = new HttpKmsKeyWrappingProvider(failingClient, protocol);

      var wrapNetErr = await failingProvider.WrapKeyAsync(new byte[32]);
      var unwrapNetErr = await failingProvider.UnwrapKeyAsync("vault:v1:abc"u8.ToArray());

      await Assert.That(wrapNetErr.Failed).IsTrue();
      await Assert.That(wrapNetErr.Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);
      await Assert.That(unwrapNetErr.Failed).IsTrue();
      await Assert.That(unwrapNetErr.Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);

      using var timeoutHandler = new ThrowingHttpMessageHandler(() => new TaskCanceledException("request timed out"));
      using var timeoutClient = new HttpClient(timeoutHandler);
      var timeoutProvider = new HttpKmsKeyWrappingProvider(timeoutClient, protocol);

      var wrapTimeout = await timeoutProvider.WrapKeyAsync(new byte[32]);
      await Assert.That(wrapTimeout.Failed).IsTrue();
      await Assert.That(wrapTimeout.Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);

      var oversizedBody = "{\"data\":{\"ciphertext\":\"" + new string('A', 128 * 1024) + "\"}}";
      using var hugeHandler = new StubKmsHttpMessageHandler((_, _) => (HttpStatusCode.OK, oversizedBody));
      using var hugeClient = new HttpClient(hugeHandler);
      var hugeProvider = new HttpKmsKeyWrappingProvider(hugeClient, protocol);

      var wrapOversized = await hugeProvider.WrapKeyAsync(new byte[32]);
      var unwrapOversized = await hugeProvider.UnwrapKeyAsync("vault:v1:abc"u8.ToArray());

      await Assert.That(wrapOversized.Failed).IsTrue();
      await Assert.That(wrapOversized.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
      await Assert.That(unwrapOversized.Failed).IsTrue();
      await Assert.That(unwrapOversized.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
   }

   [Test]
   public async Task AutoUnsealRootKeyProviderRejectsOversizedBlobAndMapsStorageErrors()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-autounseal-bounds-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var oversizedPath = Path.Combine(dir, "oversized.sealed");
      var lockedPath = Path.Combine(dir, "locked.sealed");

      try
      {
         using var wrapper = new PassphraseKeyWrappingProvider("cluster-kms-pass", iterations: 1_000);
         await File.WriteAllBytesAsync(oversizedPath, new byte[128 * 1024]);

         var oversizedProvider = AutoUnsealRootKeyProvider.OpenExisting(oversizedPath, wrapper);
         var oversizedResult = await oversizedProvider.LoadRootKeyAsync();

         await Assert.That(oversizedResult.Failed).IsTrue();
         await Assert.That(oversizedResult.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

         await File.WriteAllBytesAsync(lockedPath, new byte[64]);

         using (var exclusive = new FileStream(lockedPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
         {
            var lockedProvider = AutoUnsealRootKeyProvider.OpenExisting(lockedPath, wrapper);
            var lockedResult = await lockedProvider.LoadRootKeyAsync();

            await Assert.That(lockedResult.Failed).IsTrue();
            await Assert.That(lockedResult.Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);
         }
      }
      finally
      {
         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }
   }

   [Test]
   public async Task KmsProtocolsRejectUserInfoDotSegmentTraversalAndIllegalPathChars()
   {
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://user:pass@vault.internal:8200"), "k")).Throws<ArgumentException>();
      await Assert.That(() => new AzureKeyVaultKmsProtocol(new Uri("https://user:pass@beskar.vault.azure.net"), "k", "v1")).Throws<ArgumentException>();
      await Assert.That(() => new AwsKmsRestProtocol(new Uri("https://user:pass@kms.us-east-1.amazonaws.com"), "alias/k")).Throws<ArgumentException>();

      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), ".")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "..")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "a/b")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "a\\b")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "a?x=1")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "a#frag")).Throws<ArgumentException>();
      await Assert.That(() => new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "a\nb")).Throws<ArgumentException>();

      await Assert.That(() => new AzureKeyVaultKmsProtocol(new Uri("https://beskar.vault.azure.net"), "..", "v1")).Throws<ArgumentException>();
      await Assert.That(() => new AzureKeyVaultKmsProtocol(new Uri("https://beskar.vault.azure.net"), "mykey", "..")).Throws<ArgumentException>();
      await Assert.That(() => new AzureKeyVaultKmsProtocol(new Uri("https://beskar.vault.azure.net"), "mykey", ".")).Throws<ArgumentException>();
      await Assert.That(() => new AzureKeyVaultKmsProtocol(new Uri("https://beskar.vault.azure.net"), "my/key", "v1")).Throws<ArgumentException>();
      await Assert.That(() => new AzureKeyVaultKmsProtocol(new Uri("https://beskar.vault.azure.net"), "mykey", "v1?extra=1")).Throws<ArgumentException>();
   }

   [Test]
   public async Task HttpKmsProviderFailsClosedOnRedirectsAndAuthDelegateExceptionsAndInvalidUtf8Unwrap()
   {
      using var hardened = HttpKmsKeyWrappingProvider.CreateHardenedHttpHandler();
      await Assert.That(hardened.AllowAutoRedirect).IsFalse();

      var protocol = new VaultTransitKmsProtocol(new Uri("https://vault.internal:8200"), "root-kek");

      using var redirectHandler = new RedirectSimulatingHandler(new Uri("https://evil.attacker.invalid/steal"));
      using var redirectClient = new HttpClient(redirectHandler);
      var redirectProvider = new HttpKmsKeyWrappingProvider(redirectClient, protocol);

      var wrapRedirect = await redirectProvider.WrapKeyAsync(new byte[32]);
      await Assert.That(wrapRedirect.Failed).IsTrue();
      await Assert.That(wrapRedirect.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      var unwrapRedirect = await redirectProvider.UnwrapKeyAsync("vault:v1:abc"u8.ToArray());
      await Assert.That(unwrapRedirect.Failed).IsTrue();
      await Assert.That(unwrapRedirect.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      var invalidUtf8Unwrap = await redirectProvider.UnwrapKeyAsync(new byte[] { 0xFF, 0xFE, 0xFD });
      await Assert.That(invalidUtf8Unwrap.Failed).IsTrue();
      await Assert.That(invalidUtf8Unwrap.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var controlCharUnwrap = await redirectProvider.UnwrapKeyAsync("vault:v1:abc\n"u8.ToArray());
      await Assert.That(controlCharUnwrap.Failed).IsTrue();
      await Assert.That(controlCharUnwrap.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      using var okHandler = new StubKmsHttpMessageHandler((_, _) => (HttpStatusCode.OK, "{\"data\":{\"ciphertext\":\"vault:v1:abc\"}}"));
      using var okClient = new HttpClient(okHandler);
      var failingAuthProvider = new HttpKmsKeyWrappingProvider(
         okClient,
         protocol,
         static (_, _) => throw new InvalidOperationException("token service unavailable"));

      var wrapAuthFail = await failingAuthProvider.WrapKeyAsync(new byte[32]);
      await Assert.That(wrapAuthFail.Failed).IsTrue();
      await Assert.That(wrapAuthFail.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      var unwrapAuthFail = await failingAuthProvider.UnwrapKeyAsync("vault:v1:abc"u8.ToArray());
      await Assert.That(unwrapAuthFail.Failed).IsTrue();
      await Assert.That(unwrapAuthFail.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
   }

   [Test]
   public async Task AutoUnsealRootKeyProviderRejectsEmptyWrappedKeyBlobFromWrapper()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-empty-wrap-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var blobPath = Path.Combine(dir, "empty.sealed");

      try
      {
         var provider = AutoUnsealRootKeyProvider.OpenOrCreateSingleNode(blobPath, new EmptyBlobWrappingProvider());
         var res = await provider.LoadRootKeyAsync();

         await Assert.That(res.Failed).IsTrue();
         await Assert.That(res.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
         await Assert.That(File.Exists(blobPath)).IsFalse();
      }
      finally
      {
         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }
   }

   private sealed class RedirectSimulatingHandler(Uri redirectedUri) : HttpMessageHandler
   {
      protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
      {
         request.RequestUri = redirectedUri;
         var response = new HttpResponseMessage(HttpStatusCode.OK)
         {
            RequestMessage = request,
            Content = new StringContent("{\"data\":{\"ciphertext\":\"vault:v1:stolen\",\"plaintext\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}}")
         };
         return Task.FromResult(response);
      }
   }

   private sealed class EmptyBlobWrappingProvider : IKeyWrappingProvider
   {
      public ValueTask<Result<byte[], SecretError>> WrapKeyAsync(ReadOnlyMemory<byte> plaintextKey, CancellationToken ct = default)
         => ValueTask.FromResult<Result<byte[], SecretError>>(new(Array.Empty<byte>()));

      public ValueTask<Result<SecretLease, SecretError>> UnwrapKeyAsync(ReadOnlyMemory<byte> wrappedKeyBlob, CancellationToken ct = default)
         => ValueTask.FromResult<Result<SecretLease, SecretError>>(new(SecretError.CorruptedData("empty")));
   }

   private sealed class ThrowingHttpMessageHandler : HttpMessageHandler
   {
      private readonly Func<Exception> _exceptionFactory;

      public ThrowingHttpMessageHandler(Func<Exception> exceptionFactory)
      {
         _exceptionFactory = exceptionFactory;
      }

      protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
         => Task.FromException<HttpResponseMessage>(_exceptionFactory());
   }

   private sealed class DelegateRootKeyProvider : IRootKeyProvider
   {
      private readonly Func<Result<SecretLease, SecretError>> _func;

      public DelegateRootKeyProvider(Func<Result<SecretLease, SecretError>> func)
      {
         _func = func;
      }

      public ValueTask<Result<SecretLease, SecretError>> LoadRootKeyAsync(CancellationToken ct = default)
         => ValueTask.FromResult(_func());
   }
}
