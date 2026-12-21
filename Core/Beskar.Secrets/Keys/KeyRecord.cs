using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Keys;

internal sealed class KeyRecord : IDisposable
{
   internal KeyRecord(KeyVersionInfo info, KeyMaterial? material)
   {
      Info = info;
      Material = material;
   }

   internal KeyVersionInfo Info { get; set; }

   internal KeyMaterial? Material { get; private set; }

   internal void RevokeMaterial()
   {
      Info = Info with { State = KeyVersionState.Revoked };
      Material?.Dispose();
      Material = null;
   }

   public void Dispose()
   {
      Material?.Dispose();
      Material = null;
   }
}
