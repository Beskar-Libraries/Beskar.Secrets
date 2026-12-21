# Source Generator & Telemetry

## `Beskar.Secrets.Generator`

`Beskar.Secrets.Generator` is an incremental `netstandard2.0` Roslyn source generator bundled inside the `Beskar.Secrets` NuGet package. It emits reflection-free, NativeAOT-safe binding code with `global::`-qualified type names and escaped C# keyword identifiers for every partial class decorated with `[SecretSection]`.

### Declaring a Secret Section

```csharp
using Beskar.Secrets.Contracts.Attributes;
using Beskar.Secrets.Contracts.Primitives;

[SecretSection("payments")]
public sealed partial class PaymentSecrets
{
   [SecretProperty("stripe-api-key")]
   public SecretLease StripeApiKey { get; private set; } = null!;

   [SecretProperty("webhook-secret")]
   public SecretLease WebhookSecret { get; private set; } = null!;

   [SecretProperty("optional-fallback", Required = false)]
   public SecretLease? OptionalFallback { get; private set; }
}
```

Nested partial declarations (including inside generic outer partial types) are fully supported as long as every enclosing type is declared `partial`.

### Generated Members

For each `[SecretSection]` type, the generator implements `IDisposable` and emits:

- `public static IReadOnlyList<string> SecretPaths { get; }`
- `public bool IsDisposed { get; }`
- `public IReadOnlyDictionary<string, uint> LoadedVersions { get; private set; }`
- `public static ValueTask<Result<T, SecretError>> LoadAsync(ISecretVault vault, CancellationToken ct = default)`
- `public static ValueTask<Result<T, SecretError>> ReloadAsync(ISecretVault vault, CancellationToken ct = default)`
- `public override string ToString()` (redacted: `"PaymentSecrets [REDACTED (3 secret bindings)]"`)
- `public void Dispose()` (idempotently disposes and zeroes every `SecretLease` property)

If any required secret is missing or any vault error occurs mid-load (including `VaultSealed`, `AccessDenied`, or cancellation), the generated `finally` block deterministically disposes every `SecretLease` already fetched before returning the `SecretError`.

### Compile-Time Diagnostics

| ID | Severity | Meaning |
| :--- | :--- | :--- |
| `BSKSEC001` | Error | Type decorated with `[SecretSection]` must be declared `partial`. |
| `BSKSEC002` | Error | Property decorated with `[SecretProperty]` must have type `Beskar.Secrets.Contracts.Primitives.SecretLease`. |
| `BSKSEC003` | Error | Property decorated with `[SecretProperty]` must be a non-static, non-indexer property with a setter or `init` accessor. |
| `BSKSEC004` | Error | `[SecretProperty]` must specify a non-empty secret name. |
| `BSKSEC005` | Error | Enclosing type of a nested `[SecretSection]` must be declared `partial`. |
| `BSKSEC006` | Error | Duplicate secret path bound more than once in the same `[SecretSection]`. |
| `BSKSEC007` | Error | `[SecretSection]` target must be a non-static, non-abstract, non-generic class with a parameterless constructor. |
| `BSKSEC008` | Error | Optional property (`Required = false`) must be declared nullable (`SecretLease?`). |
| `BSKSEC009` | Error | `[SecretSection]` type or enclosing type cannot use the `file` modifier because source generation emits a separate partial source file. |

## Built-In OpenTelemetry Metrics (`SecretMetrics`)

`SecretMetrics` exposes a `System.Diagnostics.Metrics.Meter` named **`Beskar.Secrets`** (`v11.0.0`):

| Instrument | Tags | Description |
| :--- | :--- | :--- |
| `beskar.secrets.envelope.encryptions` | `algorithm`, `result` | Envelope encryption operations |
| `beskar.secrets.envelope.decryptions` | `algorithm`, `result` | Envelope decryption operations |
| `beskar.secrets.envelope.rewraps` | `result` | O(1) envelope DEK rewrap operations |
| `beskar.secrets.vault.reads` | `result` (`hit` / `miss`) | Vault secret reads |
| `beskar.secrets.vault.writes` | `result` | Vault secret writes |
| `beskar.secrets.keys.rotations` | `key` | Key version rotations |
| `beskar.secrets.auth.failures` | `reason` | AEAD, MAC, ACL, KMS/DPAPI, MQTT HMAC, or vault unseal authentication failures |
| `beskar.secrets.guards.triggered` | `reason` | Safety guards blocking destructive or unsafe operations |

## Audit Hooks (`ISecretAuditSink`)

All vaults, key rings, and protectors accept an `ISecretAuditSink` (defaulting to `NullSecretAuditSink.Instance`):

- Use `DelegateSecretAuditSink` for lightweight custom logging or metrics callbacks.
- Use `Beskar.Secrets.Audit` (`BeskarSecretsAuditSink`) for production tamper-evident SHA-256 hash-chained `Beskar.Audit` logging.
