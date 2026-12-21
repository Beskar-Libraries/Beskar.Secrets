using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Secrets.Audit.Extensions;
using Beskar.Secrets.Audit.Sinks;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Extensions;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.DependencyInjection;

Console.WriteLine("=== Beskar.Secrets + Beskar.Audit Tamper-Evident SHA-256 Hash-Chained Audit Trail ===");
Console.WriteLine();

var currentActor = "bootstrap-service";

var services = new ServiceCollection();

services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
   .AddInMemorySink();

services.AddBeskarSecretsAudit(o =>
{
   o.ScopeId = "prod-vault";
   o.ActorResolver = _ => currentActor;
});

await using var bootstrapProvider = services.BuildServiceProvider(new ServiceProviderOptions
{
   ValidateScopes = true,
   ValidateOnBuild = true
});

var secretAuditSink = bootstrapProvider.GetRequiredService<ISecretAuditSink>();
var auditBridge = bootstrapProvider.GetRequiredService<BeskarSecretsAuditSink>();
var memoryAuditSink = bootstrapProvider.GetRequiredService<InMemoryAuditSink>();

using var vault = new InMemorySecretVault(auditSink: secretAuditSink);
using var keyRing = new InMemoryKeyRing(auditSink: secretAuditSink);

var appServices = new ServiceCollection();
appServices.AddBeskarSecrets(vault, keyRing, auditSink: secretAuditSink);

await using var appProvider = appServices.BuildServiceProvider(new ServiceProviderOptions
{
   ValidateScopes = true,
   ValidateOnBuild = true
});

var protector = appProvider.GetRequiredService<EnvelopeProtector>();

Console.WriteLine("1) Performing audited secret, key, ACL-denial, and safety-guard operations...");

currentActor = "deploy-bot";
await vault.SetUtf8Async("billing/stripe-key", "sk_live_audited_01");
keyRing.CreateKey("customer-pii");

currentActor = "billing-api";
using (var read = (await vault.GetAsync("billing/stripe-key")).Success!)
{
   _ = read.Lease.Length;
}

var envelope = protector.EncryptToArray("customer-pii", "sensitive-record"u8).Success!;
using (var decrypted = protector.DecryptToLease(envelope).Success!)
{
   _ = decrypted.Length;
}

currentActor = "unprivileged-worker";
using var scoped = vault.CreateScoped(
   "unprivileged-worker",
   [SecretPolicyRule.Allow("public/*", SecretPermission.Read)],
   auditSink: secretAuditSink);
_ = await scoped.GetAsync("billing/stripe-key");

currentActor = "ops-engineer";
_ = keyRing.RevokeKey("customer-pii", version: 1);
keyRing.RotateKey("customer-pii");
keyRing.RevokeKey("customer-pii", version: 1);
await vault.DestroyAsync("billing/stripe-key");

await auditBridge.FlushAsync();

Console.WriteLine();
Console.WriteLine("2) Inspecting tamper-evident Beskar.Audit trail and verifying SHA-256 hash chain...");

var records = memoryAuditSink.Snapshot();

for (var i = 0; i < records.Count; i++)
{
   var r = records[i];
   Console.WriteLine($"   #{r.ScopeSequence.Value.ToString(CultureInfo.InvariantCulture)} [{r.Severity}] {r.EventCode} | actor={r.ActorId} | {r.Message}");
}

var prodChain = new List<AuditRecord>(records.Count);

for (var i = 0; i < records.Count; i++)
{
   if (records[i].ScopeType == "secrets" && records[i].ScopeId == "prod-vault")
   {
      prodChain.Add(records[i]);
   }
}

prodChain.Sort(static (left, right) => left.ScopeSequence.Value.CompareTo(right.ScopeSequence.Value));

var verification = await AuditChainVerifier.VerifyAsync(ToAsyncEnumerable(prodChain));
Console.WriteLine();
Console.WriteLine($"   SHA-256 Hash Chain Valid: {verification.IsValid} ({verification.VerifiedCount.ToString(CultureInfo.InvariantCulture)} records verified, dropped={auditBridge.TotalDropped.ToString(CultureInfo.InvariantCulture)}, failed={auditBridge.TotalFailed.ToString(CultureInfo.InvariantCulture)})");

static async IAsyncEnumerable<AuditRecord> ToAsyncEnumerable(IReadOnlyList<AuditRecord> items)
{
   for (var i = 0; i < items.Count; i++)
   {
      yield return items[i];
   }

   await Task.CompletedTask;
}
