using System.Security.Cryptography;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Keys;

internal sealed class AsymmetricKeyRecord : IDisposable
{
   internal AsymmetricKeyRecord(SigningPublicKeyInfo info, ECDsa key)
   {
      Info = info;
      Key = key;
   }

   internal SigningPublicKeyInfo Info { get; set; }

   internal ECDsa Key { get; }

   public void Dispose() => Key.Dispose();
}
