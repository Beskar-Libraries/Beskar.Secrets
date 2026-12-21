using Beskar.Secrets.Synced.Enums;

namespace Beskar.Secrets.Synced.Models;

/// <summary>
/// Lightweight, secret-free invalidation notification broadcast over an <see cref="Interfaces.ISecretInvalidationBus"/>
/// (such as <c>Beskar.Mqtt</c>) whenever a node commits a new database revision.
/// </summary>
/// <param name="Revision">Monotonic database revision committed by the writing node.</param>
/// <param name="EntityKind">Entity category modified.</param>
/// <param name="MutationKind">Mutation kind committed.</param>
/// <param name="TargetName">Logical secret or key name.</param>
/// <param name="OriginNodeId">Identifier of the node that committed the write.</param>
public readonly record struct SecretSyncNotification(
   long Revision,
   SyncedEntityKind EntityKind,
   SyncedMutationKind MutationKind,
   string TargetName,
   string OriginNodeId);
