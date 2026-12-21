using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Access;

internal sealed class ScopedSecretChangeFilter : ISecretChangeObserver
{
   private readonly ISecretChangeObserver _inner;
   private readonly SecretAccessPolicy _policy;

   internal ScopedSecretChangeFilter(ISecretChangeObserver inner, SecretAccessPolicy policy)
   {
      _inner = inner;
      _policy = policy;
   }

   public void OnChanged(in SecretChangeEvent changeEvent)
   {
      if (_policy.IsAllowed(changeEvent.SecretName, SecretPermission.Read)
         || _policy.IsAllowed(changeEvent.SecretName, SecretPermission.ReadMetadata))
      {
         _inner.OnChanged(in changeEvent);
      }
   }
}
