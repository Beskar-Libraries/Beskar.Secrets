using Beskar.Secrets.Contracts.Attributes;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Benchmarks;

[SecretSection("payments")]
public sealed partial class BenchSecretsSection
{
   [SecretProperty("stripe-key")]
   public SecretLease StripeKey { get; private set; } = null!;
}
