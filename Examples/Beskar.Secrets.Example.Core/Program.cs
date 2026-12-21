using System.Globalization;
using System.Text;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Example.Core;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Vault;

Console.WriteLine("=== Beskar.Secrets Core Example: Single-Exe Sealed Vault, Envelope Crypto & Source Generator ===");
Console.WriteLine();

var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-secrets-ex-core-{Guid.NewGuid():N}");
Directory.CreateDirectory(tempDir);
var vaultPath = Path.Combine(tempDir, "single-exe.bskv");

try
{
   Console.WriteLine("1) Shamir 2-of-3 Threshold SealedFileVault + Seal/Unseal Cycle");

   SecretLease[] shares;

   using (var vault = new SealedFileVault(new SealedFileVaultOptions { FilePath = vaultPath, PassphraseIterations = 1_000 }))
   {
      shares = vault.InitializeWithShamir(totalShares: 3, threshold: 2).Success!;

      await vault.SetUtf8Async("payments/stripe-api-key", "sk_live_beskar_v1");
      await vault.SetUtf8Async("payments/webhook-signing-key", "whsec_beskar_v1");
      await vault.SetUtf8Async("tenants/acme/byok", "acme-byok-material-v1", SecretPutOptions.ForEncryptionKey());

      vault.KeyRing.CreateKey("customer-pii", CipherAlgorithm.Aes256Gcm);
      vault.Seal();
      Console.WriteLine($"   Initialized Shamir 2-of-3 vault (gen {vault.Generation.ToString(CultureInfo.InvariantCulture)}) and sealed it.");
   }

   try
   {
      using var reopened = new SealedFileVault(new SealedFileVaultOptions { FilePath = vaultPath, PassphraseIterations = 1_000 });
      var step1 = reopened.SubmitUnsealShare(shares[0]).Success;
      Console.WriteLine($"   Submitted share 1 -> progress {step1.SubmittedShares.ToString(CultureInfo.InvariantCulture)}/{step1.Threshold.ToString(CultureInfo.InvariantCulture)}, unsealed={step1.IsUnsealed}");

      var step2 = reopened.SubmitUnsealShare(shares[2]).Success;
      Console.WriteLine($"   Submitted share 3 -> progress {step2.SubmittedShares.ToString(CultureInfo.InvariantCulture)}/{step2.Threshold.ToString(CultureInfo.InvariantCulture)}, unsealed={step2.IsUnsealed}");
      Console.WriteLine();

      Console.WriteLine("2) Source-Generated [SecretSection] Binding, Redaction & Hot Reload");
      using var paymentSecrets = (await PaymentSecrets.LoadAsync(reopened)).Success!;
      Console.WriteLine($"   Loaded section : {paymentSecrets}");
      Console.WriteLine($"   Stripe key v{paymentSecrets.LoadedVersions["payments/stripe-api-key"].ToString(CultureInfo.InvariantCulture)}  : {paymentSecrets.StripeApiKey.ExposeUtf8String()}");
      Console.WriteLine($"   Optional token : {(paymentSecrets.FallbackToken is null ? "<not set>" : "present")}");

      await reopened.SetUtf8Async("payments/stripe-api-key", "sk_live_beskar_v2");
      using var reloaded = (await PaymentSecrets.ReloadAsync(reopened)).Success!;
      Console.WriteLine($"   Reloaded key v{reloaded.LoadedVersions["payments/stripe-api-key"].ToString(CultureInfo.InvariantCulture)}: {reloaded.StripeApiKey.ExposeUtf8String()}");
      Console.WriteLine();

      Console.WriteLine("3) Envelope Encryption, Key Rotation (Aes256Gcm -> ChaCha20Poly1305) & O(1) DEK Rewrap");
      var protector = new EnvelopeProtector(reopened.KeyRing);
      var aad = "tenant:acme|order:42"u8;
      var ciphertextV1 = protector.EncryptToArray("customer-pii", "DE89-3704-0044-0532-0130-00"u8, aad).Success!;

      reopened.KeyRing.RotateKey("customer-pii", CipherAlgorithm.ChaCha20Poly1305);
      Console.WriteLine($"   After rotation: NeedsRewrap(v1) = {protector.NeedsRewrap(ciphertextV1)}");

      var ciphertextV2 = protector.RewrapToArray(ciphertextV1).Success!;
      using var plain = protector.DecryptToLease(ciphertextV2, aad).Success!;
      Console.WriteLine($"   Rewrapped v2 decrypted: {plain.ExposeUtf8String()}");
      Console.WriteLine();

      Console.WriteLine("4) Chunked Streaming AEAD + ECDSA Signing + Least-Privilege ACL + BYOK Guard");
      var streamProtector = new ChunkedStreamProtector(reopened.KeyRing);
      await using var sourceStream = new MemoryStream(Encoding.UTF8.GetBytes("Large streaming backup payload protected with per-chunk AEAD."));
      await using var encryptedStream = new MemoryStream();
      await using var decryptedStream = new MemoryStream();

      await streamProtector.EncryptAsync("customer-pii", sourceStream, encryptedStream, associatedData: "backup:daily"u8.ToArray());
      encryptedStream.Position = 0;
      await streamProtector.DecryptAsync(encryptedStream, decryptedStream, associatedData: "backup:daily"u8.ToArray());
      Console.WriteLine($"   Stream roundtrip ({decryptedStream.Length.ToString(CultureInfo.InvariantCulture)} bytes): {Encoding.UTF8.GetString(decryptedStream.ToArray())}");

      using var signingRing = new AsymmetricSigningKeyRing();
      signingRing.CreateKey("jwt-issuer", SigningAlgorithm.EcdsaP256Sha256);
      var signature = signingRing.SignData("jwt-issuer", "sub=alice|role=admin"u8).Success!;
      var verified = signingRing.VerifyData("jwt-issuer", "sub=alice|role=admin"u8, signature);
      Console.WriteLine($"   ECDSA P-256 signature valid: {verified.IsSuccess} (key v{verified.Success.ToString(CultureInfo.InvariantCulture)})");

      using var scopedPayments = reopened.CreateScoped(
         "payments-worker",
         [SecretPolicyRule.Allow("payments/*", SecretPermission.Read)]);

      var allowedRead = await scopedPayments.GetAsync("payments/stripe-api-key");
      allowedRead.Success?.Dispose();
      var deniedRead = await scopedPayments.GetAsync("tenants/acme/byok");
      Console.WriteLine($"   ACL check: payments/* allowed={allowedRead.IsSuccess}, tenants/* denied={deniedRead.Error.Code.ToFastString()}");

      var pruneGuard = await reopened.SetUtf8Async("tenants/acme/byok", "acme-byok-material-v2", new SecretPutOptions { MaxVersions = 1 });
      Console.WriteLine($"   BYOK retention guard blocked MaxVersions=1: {pruneGuard.Error.Code.ToFastString()}");

      using var byokRing = reopened.AsKeyRing();
      var byokProtector = new EnvelopeProtector(byokRing);
      var byokEnv = byokProtector.EncryptToArray("tenants/acme/byok", "tenant-secret-row"u8).Success!;
      await reopened.SetUtf8Async("tenants/acme/byok", "acme-byok-material-v2");
      Console.WriteLine($"   BYOK secret rotated -> NeedsRewrap={byokProtector.NeedsRewrap(byokEnv)}");
   }
   finally
   {
      for (var i = 0; i < shares.Length; i++)
      {
         shares[i].Dispose();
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
