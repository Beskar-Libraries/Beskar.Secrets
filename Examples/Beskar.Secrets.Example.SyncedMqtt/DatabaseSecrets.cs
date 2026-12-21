using Beskar.Secrets.Contracts.Attributes;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Example.SyncedMqtt;

[SecretSection("database")]
internal sealed partial class DatabaseSecrets
{
   [SecretProperty("primary-password")]
   public SecretLease PrimaryPassword { get; private set; } = null!;
}
