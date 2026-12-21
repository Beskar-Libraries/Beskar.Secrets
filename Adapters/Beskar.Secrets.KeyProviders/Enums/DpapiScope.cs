using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.KeyProviders.Enums;

/// <summary>
/// Protection scope for Windows Data Protection API (DPAPI).
/// </summary>
[FastEnum]
public enum DpapiScope : byte
{
   /// <summary>Binds wrapped key material to the current Windows user account credentials.</summary>
   CurrentUser = 1,

   /// <summary>Binds wrapped key material to the local Windows machine (suitable for Windows services).</summary>
   LocalMachine = 2
}
