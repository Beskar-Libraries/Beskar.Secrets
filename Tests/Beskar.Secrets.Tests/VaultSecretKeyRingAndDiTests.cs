using Beskar.Secrets.Access;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Extensions;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Tests.Support;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Secrets.Tests;

public sealed class VaultSecretKeyRingAndDiTests
{
   [Test]
   public async Task VaultSecretKeyRingDecryptsExpiredHistoricalVersionsAndGuardsPruningAndActiveRevocation()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
      using var vault = new InMemorySecretVault(clock);
      using var keyRing = vault.AsKeyRing();

      await Assert.That(keyRing.CreateKey("tenant-byok", lifetime: TimeSpan.FromMinutes(30)).IsSuccess).IsTrue();

      var blockedPrune = await vault.SetUtf8Async("tenant-byok", "prune-attempt", new SecretPutOptions { MaxVersions = 1 });
      await Assert.That(blockedPrune.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

      var blockedRevoke = keyRing.RevokeKey("tenant-byok", 1);
      await Assert.That(blockedRevoke.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

      var protector = new EnvelopeProtector(keyRing, clock);
      var aad = "tenant:acme"u8.ToArray();
      var envV1 = protector.EncryptToArray("tenant-byok", "historical-payload"u8, aad).Success!;

      clock.Advance(TimeSpan.FromMinutes(45));

      await Assert.That(protector.EncryptToArray("tenant-byok", "blocked"u8, aad).Error.Code).IsEqualTo(SecretErrorCode.KeyExpired);

      using (var decV1 = protector.DecryptToLease(envV1, aad).Success!)
      {
         await Assert.That(decV1.ExposeUtf8String()).IsEqualTo("historical-payload");
      }

      var rotated = keyRing.RotateKey("tenant-byok", lifetime: TimeSpan.FromDays(30));
      await Assert.That(rotated.IsSuccess).IsTrue();
      await Assert.That(rotated.Success.Version).IsEqualTo(2u);

      var envV2 = protector.RewrapToArray(envV1).Success!;
      await Assert.That(protector.NeedsRewrap(envV2)).IsFalse();

      using (var decV2 = protector.DecryptToLease(envV2, aad).Success!)
      {
         await Assert.That(decV2.ExposeUtf8String()).IsEqualTo("historical-payload");
      }

      using var scopedDeny = vault.CreateScoped("blocked", [SecretPolicyRule.Deny("tenant-byok", SecretPermission.Read)], clock);
      await Assert.That((await scopedDeny.GetHistoricalForDecryptionAsync("tenant-byok", 1)).Error.Code).IsEqualTo(SecretErrorCode.AccessDenied);
   }

   [Test]
   public async Task CoreDiRegistrationsPassStrictScopeAndBuildValidation()
   {
      using var vault = new InMemorySecretVault();
      using var keyRing = new InMemoryKeyRing();
      keyRing.CreateKey("di-enc");
      keyRing.CreateKey("di-mac", purpose: KeyPurpose.SymmetricSigning);

      var services = new ServiceCollection();
      services.AddBeskarSecrets(vault, keyRing);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var resolvedVault = provider.GetRequiredService<ISecretVault>();
      var resolvedRing = provider.GetRequiredService<IKeyRing>();
      var envelope = provider.GetRequiredService<EnvelopeProtector>();
      var stream = provider.GetRequiredService<ChunkedStreamProtector>();
      var mac = provider.GetRequiredService<MacProtector>();

      await Assert.That(ReferenceEquals(resolvedVault, vault)).IsTrue();
      await Assert.That(ReferenceEquals(resolvedRing, keyRing)).IsTrue();
      await Assert.That(stream).IsNotNull();
      await Assert.That(mac).IsNotNull();

      var sealedBytes = envelope.EncryptToArray("di-enc", "hello-di"u8).Success!;
      using var opened = envelope.DecryptToLease(sealedBytes).Success!;
      await Assert.That(opened.ExposeUtf8String()).IsEqualTo("hello-di");
   }
}
