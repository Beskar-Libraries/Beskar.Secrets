using System.Text.Json;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Generator.Tests.Fixtures;
using Beskar.Secrets.Vault;

namespace Beskar.Secrets.Generator.Tests;

public sealed class SecretsGeneratorRuntimeTests
{
   [Test]
   public async Task GeneratedLoaderBindsSecretsTracksVersionsSupportsReloadAndBlocksJsonSerialization()
   {
      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("payments/primary-key", "pk_live_12345");
      await vault.SetUtf8Async("payments/webhook-secret", "whsec_67890");

      var loadResult = await SamplePaymentSecrets.LoadAsync(vault);
      await Assert.That(loadResult.IsSuccess).IsTrue();

      var section = loadResult.Success!;
      var primaryLease = section.PrimaryKey;
      var webhookLease = section.WebhookSecret;

      await Assert.That(SamplePaymentSecrets.SecretPaths.Count).IsEqualTo(3);
      await Assert.That(section.IsDisposed).IsFalse();
      await Assert.That(section.ToString()).IsEqualTo("SamplePaymentSecrets [REDACTED (3 secret bindings)]");
      await Assert.That(section.LoadedVersions["payments/primary-key"]).IsEqualTo(1u);
      await Assert.That(section.LoadedVersions["payments/webhook-secret"]).IsEqualTo(1u);
      await Assert.That(primaryLease.ExposeUtf8String()).IsEqualTo("pk_live_12345");
      await Assert.That(webhookLease.ExposeUtf8String()).IsEqualTo("whsec_67890");
      await Assert.That(section.OptionalFallback).IsNull();
      await Assert.That(() => JsonSerializer.Serialize(section)).Throws<JsonException>();

      await vault.SetUtf8Async("payments/primary-key", "pk_live_rotated_v2");
      var reloadResult = await SamplePaymentSecrets.ReloadAsync(vault);
      await Assert.That(reloadResult.IsSuccess).IsTrue();

      using var reloaded = reloadResult.Success!;
      await Assert.That(reloaded.PrimaryKey.ExposeUtf8String()).IsEqualTo("pk_live_rotated_v2");
      await Assert.That(reloaded.LoadedVersions["payments/primary-key"]).IsEqualTo(2u);

      section.Dispose();

      await Assert.That(section.IsDisposed).IsTrue();
      await Assert.That(primaryLease.IsDisposed).IsTrue();
      await Assert.That(webhookLease.IsDisposed).IsTrue();
   }

   [Test]
   public async Task GeneratedLoaderFailsWhenRequiredSecretIsMissing()
   {
      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("payments/primary-key", "pk_live_only");

      var loadResult = await SamplePaymentSecrets.LoadAsync(vault);

      await Assert.That(loadResult.Failed).IsTrue();
      await Assert.That(loadResult.Error.Code).IsEqualTo(SecretErrorCode.NotFound);
   }

   [Test]
   public async Task GeneratedNestedAndEmptySectionsLoadAndDisposeCleanly()
   {
      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("nested/api-token", "tok_nested_01");

      var nestedResult = await NestedSecretsHost<int>.InnerCredentials.LoadAsync(vault);
      await Assert.That(nestedResult.IsSuccess).IsTrue();

      using (var nested = nestedResult.Success!)
      {
         await Assert.That(nested.ApiToken.ExposeUtf8String()).IsEqualTo("tok_nested_01");
      }

      var emptyResult = await EmptySecretsSection.LoadAsync(vault);
      await Assert.That(emptyResult.IsSuccess).IsTrue();

      using var empty = emptyResult.Success!;
      await Assert.That(EmptySecretsSection.SecretPaths.Count).IsEqualTo(0);
      await Assert.That(empty.LoadedVersions.Count).IsEqualTo(0);
   }
}
