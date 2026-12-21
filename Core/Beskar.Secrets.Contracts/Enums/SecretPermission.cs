namespace Beskar.Secrets.Contracts.Enums;

/// <summary>
/// Bitmask of least-privilege secret vault operations assignable to a <see cref="Models.SecretPolicyRule"/>.
/// </summary>
[Flags]
public enum SecretPermission : uint
{
   /// <summary>No permissions granted.</summary>
   None = 0,

   /// <summary>Permission to read secret values.</summary>
   Read = 1 << 0,

   /// <summary>Permission to create or update secret values.</summary>
   Write = 1 << 1,

   /// <summary>Permission to soft-delete secrets.</summary>
   Delete = 1 << 2,

   /// <summary>Permission to restore soft-deleted secrets.</summary>
   Undelete = 1 << 3,

   /// <summary>Permission to permanently shred and destroy secret versions.</summary>
   Destroy = 1 << 4,

   /// <summary>Permission to list secret names matching permitted paths.</summary>
   List = 1 << 5,

   /// <summary>Permission to inspect non-sensitive secret metadata and version history.</summary>
   ReadMetadata = 1 << 6,

   /// <summary>Grants all secret vault permissions.</summary>
   All = Read | Write | Delete | Undelete | Destroy | List | ReadMetadata
}
