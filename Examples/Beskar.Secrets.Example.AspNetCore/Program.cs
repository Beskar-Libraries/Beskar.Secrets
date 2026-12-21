using System.Globalization;
using Beskar.Secrets.AspNetCore.Extensions;
using Beskar.Secrets.AspNetCore.HealthChecks;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Example.AspNetCore;
using Beskar.Secrets.KeyProviders.Providers;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Options;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Vault;
using Beskar.Secrets.Vault;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;

Console.WriteLine("=== Beskar.Secrets ASP.NET Core & KeyProviders Example ===");
Console.WriteLine();

var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-secrets-ex-aspnet-{Guid.NewGuid():N}");
Directory.CreateDirectory(tempDir);

var wrappedKeyPath = Path.Combine(tempDir, "root-key.wrapped");
var dbPath = Path.Combine(tempDir, "aspnet-secrets.db");
var connString = new SqliteConnectionStringBuilder
{
   DataSource = dbPath,
   Mode = SqliteOpenMode.ReadWriteCreate,
   Pooling = false
}.ToString();

try
{
   Console.WriteLine("1) Auto-Unseal Root Key Bootstrap (Passphrase Wrapper + Composite Fallback Chain)");
   using var wrapper = new PassphraseKeyWrappingProvider("demo-kms-master-passphrase", iterations: 1_000);
   var autoUnseal = AutoUnsealRootKeyProvider.OpenOrCreateSingleNode(wrappedKeyPath, wrapper);
   var compositeProvider = new CompositeRootKeyProvider([autoUnseal]);

   using var rootKeyLease = (await compositeProvider.LoadRootKeyAsync()).Success!;
   using var sealingKeys = new EpochSealingKeyRing(rootKeyLease.AsSpan(), initialEpoch: 1);
   Console.WriteLine($"   Bootstrapped {rootKeyLease.Length.ToString(CultureInfo.InvariantCulture)}-byte auto-unseal root key -> {wrappedKeyPath}");
   Console.WriteLine();

   Console.WriteLine("2) ASP.NET Core DI Container, Hosted Startup & Health Checks");
   var store = new RelationalSecretBackingStore(() => new SqliteConnection(connString), SecretSqlDialect.Sqlite);
   var syncedVault = new SyncedSecretVault(store, sealingKeys, options: new SyncedSecretVaultOptions { NodeId = "web-01" });

   var services = new ServiceCollection();
   services.AddLogging();
   services.AddBeskarSecretsSynced(syncedVault);
   services.AddHealthChecks().AddBeskarSecrets(
      options: new BeskarSecretsHealthCheckOptions { MaxHealthyReplicationLag = 0, MaxDegradedReplicationLag = 10 });

   await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
   {
      ValidateScopes = true,
      ValidateOnBuild = true
   });

   var hostedServices = provider.GetServices<IHostedService>().ToList();

   for (var i = 0; i < hostedServices.Count; i++)
   {
      await hostedServices[i].StartAsync(CancellationToken.None);
   }

   var vault = provider.GetRequiredService<ISecretVault>();
   var envelope = provider.GetRequiredService<EnvelopeProtector>();
   var healthService = provider.GetRequiredService<HealthCheckService>();

   await vault.SetUtf8Async("app/jwt-secret", "jwt_signing_secret_v1");
   await syncedVault.CreateKeyAsync("session-cookies");

   var report = await healthService.CheckHealthAsync();
   var entry = report.Entries["beskar-secrets"];
   Console.WriteLine($"   Health check : {entry.Status} ({entry.Description})");
   Console.WriteLine($"   Node metadata: rev={entry.Data["local_revision"]}, epoch={entry.Data["sealing_epoch"]}, active_secrets={entry.Data["active_secrets"]}");
   Console.WriteLine();

   Console.WriteLine("3) Live-Reloading IConfiguration + Source-Generated [SecretSection] + EnvelopeProtector");
   var configuration = new ConfigurationBuilder()
      .AddBeskarSecrets(vault, prefix: "app/", stripPrefix: true, reloadOnChange: true)
      .Build();

   Console.WriteLine($"   Initial IConfiguration[\"jwt-secret\"]: {configuration["jwt-secret"]}");

   await vault.SetUtf8Async("app/jwt-secret", "jwt_signing_secret_v2");
   Console.WriteLine($"   After rotation IConfiguration[\"jwt-secret\"]: {configuration["jwt-secret"]}");

   using var appSecrets = (await AppSecrets.LoadAsync(vault)).Success!;
   Console.WriteLine($"   Generated AppSecrets: {appSecrets} (v{appSecrets.LoadedVersions["app/jwt-secret"].ToString(CultureInfo.InvariantCulture)})");

   var sealedCookie = envelope.EncryptToArray("session-cookies", "uid=9912"u8).Success!;
   using var openedCookie = envelope.DecryptToLease(sealedCookie).Success!;
   Console.WriteLine($"   EnvelopeProtector from DI roundtrip: {openedCookie.ExposeUtf8String()}");

   for (var i = hostedServices.Count - 1; i >= 0; i--)
   {
      await hostedServices[i].StopAsync(CancellationToken.None);
   }
}
finally
{
   SqliteConnection.ClearAllPools();

   if (Directory.Exists(tempDir))
   {
      Directory.Delete(tempDir, recursive: true);
   }
}
