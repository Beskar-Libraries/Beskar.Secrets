using Beskar.Secrets.Synced.Enums;

namespace Beskar.Secrets.Synced.Models;

/// <summary>
/// Encrypted append-only mutation record persisted in an <see cref="Interfaces.ISecretBackingStore"/>.
/// Contains zero plaintext secret or key material.
/// </summary>
/// <param name="Revision">Globally monotonic 1-based log revision assigned by the backing store.</param>
/// <param name="EntityKind">Whether the record targets a secret or key family.</param>
/// <param name="TargetName">Logical secret or key family name (bound into row AEAD AAD).</param>
/// <param name="Version">Associated secret or key version (bound into row AEAD AAD).</param>
/// <param name="Epoch">Sealing key epoch used to encrypt <paramref name="EncryptedPayload"/>.</param>
/// <param name="CreatedAtUtcTicks">UTC creation timestamp in ticks.</param>
/// <param name="EncryptedPayload">AEAD-protected binary payload frame.</param>
public readonly record struct EncryptedBackingRecord(
   long Revision,
   SyncedEntityKind EntityKind,
   string TargetName,
   uint Version,
   uint Epoch,
   long CreatedAtUtcTicks,
   byte[] EncryptedPayload);
