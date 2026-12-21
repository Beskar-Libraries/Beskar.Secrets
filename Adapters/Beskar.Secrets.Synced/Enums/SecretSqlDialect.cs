using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Synced.Enums;

/// <summary>
/// SQL dialect used by <see cref="Stores.RelationalSecretBackingStore"/>.
/// </summary>
[FastEnum]
public enum SecretSqlDialect : byte
{
   /// <summary>SQLite (single-exe or local WAL file).</summary>
   Sqlite = 1,

   /// <summary>PostgreSQL (clustered production backend).</summary>
   PostgreSql = 2
}
