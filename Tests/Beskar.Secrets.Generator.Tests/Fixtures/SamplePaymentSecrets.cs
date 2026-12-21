using Beskar.Secrets.Contracts.Attributes;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Generator.Tests.Fixtures;

[SecretSection("payments")]
public sealed partial class SamplePaymentSecrets
{
   [SecretProperty("primary-key")]
   public SecretLease PrimaryKey { get; private set; } = null!;

   [SecretProperty("webhook-secret")]
   public SecretLease WebhookSecret { get; private set; } = null!;

   [SecretProperty("optional-fallback", Required = false)]
   public SecretLease? OptionalFallback { get; private set; }
}
