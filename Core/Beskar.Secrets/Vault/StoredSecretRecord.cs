using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Vault;

internal sealed class StoredSecretRecord : IDisposable
{
   internal StoredSecretRecord(SecretMetadata metadata, SecretLease? lease)
   {
      Metadata = metadata;
      Lease = lease;
   }

   internal SecretMetadata Metadata { get; set; }

   internal SecretLease? Lease { get; set; }

   internal void DestroyMaterial()
   {
      Lease?.Dispose();
      Lease = null;
      Metadata = Metadata with { IsDeleted = true, IsDestroyed = true };
   }

   public void Dispose()
   {
      Lease?.Dispose();
      Lease = null;
   }
}
