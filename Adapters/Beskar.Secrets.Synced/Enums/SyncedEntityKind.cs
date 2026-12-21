using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Synced.Enums;

/// <summary>
/// Categorizes whether a persisted delta-log record mutates a vault secret or a key-ring key family.
/// </summary>
[FastEnum]
public enum SyncedEntityKind : byte
{
   /// <summary>A versioned secret stored in the vault.</summary>
   Secret = 1,

   /// <summary>A versioned cryptographic key family stored in the key ring.</summary>
   Key = 2
}
