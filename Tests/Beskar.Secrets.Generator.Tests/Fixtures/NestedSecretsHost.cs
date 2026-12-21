using Beskar.Secrets.Contracts.Attributes;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Generator.Tests.Fixtures;

public sealed partial class NestedSecretsHost<TMarker>
{
   [SecretSection("nested")]
   public sealed partial class InnerCredentials
   {
      [SecretProperty("api-token")]
      public SecretLease ApiToken { get; init; } = null!;
   }
}
