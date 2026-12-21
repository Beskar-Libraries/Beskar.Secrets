using System.Text.Json;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Generator.Tests.Fixtures;
using Beskar.Secrets.Vault;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Generator.Tests;

public sealed class SecretsGeneratorRuntimeTests
{
   [Test]
   public async Task GeneratedLoaderBindsAllRequiredAndOptionalSecretsTracksVersionsReloadsAndRedacts()
   {
      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("payments/primary-key", "pk_live_12345");
      await vault.SetUtf8Async("payments/webhook-secret", "whsec_67890");
      await vault.SetUtf8Async("payments/optional-fallback", "fb_live_999");

      var loadResult = await SamplePaymentSecrets.LoadAsync(vault);
      await Assert.That(loadResult.IsSuccess).IsTrue();

      var section = loadResult.Success!;
      var primaryLease = section.PrimaryKey;
      var webhookLease = section.WebhookSecret;
      var fallbackLease = section.OptionalFallback!;

      await Assert.That(SamplePaymentSecrets.SecretPaths.Count).IsEqualTo(3);
      await Assert.That(section.IsDisposed).IsFalse();
      await Assert.That(section.ToString()).IsEqualTo("SamplePaymentSecrets [REDACTED (3 secret bindings)]");
      await Assert.That(section.LoadedVersions["payments/primary-key"]).IsEqualTo(1u);
      await Assert.That(section.LoadedVersions["payments/webhook-secret"]).IsEqualTo(1u);
      await Assert.That(section.LoadedVersions["payments/optional-fallback"]).IsEqualTo(1u);
      await Assert.That(primaryLease.ExposeUtf8String()).IsEqualTo("pk_live_12345");
      await Assert.That(webhookLease.ExposeUtf8String()).IsEqualTo("whsec_67890");
      await Assert.That(fallbackLease.ExposeUtf8String()).IsEqualTo("fb_live_999");
      await Assert.That(() => JsonSerializer.Serialize(section)).Throws<JsonException>();

      await vault.SetUtf8Async("payments/primary-key", "pk_live_rotated_v2");
      await vault.DeleteAsync("payments/optional-fallback");

      var reloadResult = await SamplePaymentSecrets.ReloadAsync(vault);
      await Assert.That(reloadResult.IsSuccess).IsTrue();

      using var reloaded = reloadResult.Success!;
      await Assert.That(reloaded.PrimaryKey.ExposeUtf8String()).IsEqualTo("pk_live_rotated_v2");
      await Assert.That(reloaded.LoadedVersions["payments/primary-key"]).IsEqualTo(2u);
      await Assert.That(reloaded.OptionalFallback).IsNull();
      await Assert.That(reloaded.LoadedVersions.ContainsKey("payments/optional-fallback")).IsFalse();

      section.Dispose();
      section.Dispose();

      await Assert.That(section.IsDisposed).IsTrue();
      await Assert.That(primaryLease.IsDisposed).IsTrue();
      await Assert.That(webhookLease.IsDisposed).IsTrue();
      await Assert.That(fallbackLease.IsDisposed).IsTrue();
   }

   [Test]
   public async Task GeneratedLoaderFailsClosedOnMissingRequiredAccessDeniedAndExpiredOptionalSecrets()
   {
      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("payments/primary-key", "pk_live_only");

      var missingRequired = await SamplePaymentSecrets.LoadAsync(vault);
      await Assert.That(missingRequired.Failed).IsTrue();
      await Assert.That(missingRequired.Error.Code).IsEqualTo(SecretErrorCode.NotFound);

      await vault.SetUtf8Async("payments/webhook-secret", "whsec_ok");

      using var scopedNoFallback = vault.CreateScoped(
         "restricted-service",
         [
            SecretPolicyRule.Allow("payments/primary-key", SecretPermission.Read),
            SecretPolicyRule.Allow("payments/webhook-secret", SecretPermission.Read)
         ]);

      var deniedOptional = await SamplePaymentSecrets.LoadAsync(scopedNoFallback);
      await Assert.That(deniedOptional.Failed).IsTrue();
      await Assert.That(deniedOptional.Error.Code).IsEqualTo(SecretErrorCode.AccessDenied);

      await vault.SetUtf8Async("payments/optional-fallback", "destroyed-val");
      await vault.DestroyAsync("payments/optional-fallback");

      var destroyedOptional = await SamplePaymentSecrets.LoadAsync(vault);
      await Assert.That(destroyedOptional.Failed).IsTrue();
      await Assert.That(destroyedOptional.Error.Code).IsEqualTo(SecretErrorCode.SecretDestroyed);
   }

   [Test]
   public async Task GeneratedLoaderValidatesNullVaultAndCancellationForNormalAndEmptySections()
   {
      using var vault = new InMemorySecretVault();
      using var cts = new CancellationTokenSource();
      cts.Cancel();

      await Assert.That(async () => await SamplePaymentSecrets.LoadAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await EmptySecretsSection.LoadAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await SamplePaymentSecrets.LoadAsync(vault, cts.Token)).Throws<OperationCanceledException>();
      await Assert.That(async () => await EmptySecretsSection.LoadAsync(vault, cts.Token)).Throws<OperationCanceledException>();
   }

   [Test]
   public async Task GeneratedNestedGenericAndEmptySectionsLoadReloadAndDisposeCleanly()
   {
      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("nested/api-token", "tok_nested_01");

      var nestedIntResult = await NestedSecretsHost<int>.InnerCredentials.LoadAsync(vault);
      var nestedStringResult = await NestedSecretsHost<string>.InnerCredentials.LoadAsync(vault);
      await Assert.That(nestedIntResult.IsSuccess).IsTrue();
      await Assert.That(nestedStringResult.IsSuccess).IsTrue();

      using (var nestedInt = nestedIntResult.Success!)
      using (var nestedString = nestedStringResult.Success!)
      {
         await Assert.That(nestedInt.ApiToken.ExposeUtf8String()).IsEqualTo("tok_nested_01");
         await Assert.That(nestedString.ApiToken.ExposeUtf8String()).IsEqualTo("tok_nested_01");
      }

      var emptyResult = await EmptySecretsSection.LoadAsync(vault);
      await Assert.That(emptyResult.IsSuccess).IsTrue();

      using var empty = emptyResult.Success!;
      await Assert.That(EmptySecretsSection.SecretPaths.Count).IsEqualTo(0);
      await Assert.That(empty.LoadedVersions.Count).IsEqualTo(0);
      await Assert.That(empty.ToString()).IsEqualTo("EmptySecretsSection [REDACTED (0 secret bindings)]");
   }
}
