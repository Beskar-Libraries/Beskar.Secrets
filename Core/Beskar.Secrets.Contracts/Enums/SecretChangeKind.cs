using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Contracts.Enums;

/// <summary>
/// Kind of mutation reported by <see cref="Models.SecretChangeEvent"/>.
/// </summary>
[FastEnum]
public enum SecretChangeKind : byte
{
   /// <summary>A new secret version was created or updated.</summary>
   Written = 1,

   /// <summary>A secret was soft-deleted and remains recoverable until destroyed.</summary>
   SoftDeleted = 2,

   /// <summary>A soft-deleted secret was restored to active status.</summary>
   Undeleted = 3,

   /// <summary>One or more secret versions were permanently zeroed and destroyed.</summary>
   Destroyed = 4
}
