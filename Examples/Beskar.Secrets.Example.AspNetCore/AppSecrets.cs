using Beskar.Secrets.Contracts.Attributes;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Example.AspNetCore;

[SecretSection("app")]
internal sealed partial class AppSecrets
{
   [SecretProperty("jwt-secret")]
   public SecretLease JwtSecret { get; private set; } = null!;
}
