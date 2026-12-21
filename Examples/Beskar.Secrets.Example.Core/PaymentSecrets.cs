using Beskar.Secrets.Contracts.Attributes;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Example.Core;

[SecretSection("payments")]
internal sealed partial class PaymentSecrets
{
   [SecretProperty("stripe-api-key")]
   public SecretLease StripeApiKey { get; private set; } = null!;

   [SecretProperty("webhook-signing-key")]
   public SecretLease WebhookSigningKey { get; private set; } = null!;

   [SecretProperty("fallback-token", Required = false)]
   public SecretLease? FallbackToken { get; private set; }
}
