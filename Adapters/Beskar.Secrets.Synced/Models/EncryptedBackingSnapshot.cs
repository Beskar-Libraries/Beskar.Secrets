namespace Beskar.Secrets.Synced.Models;

/// <summary>
/// Encrypted full state snapshot stored in an <see cref="Interfaces.ISecretBackingStore"/> to accelerate cold starts,
/// compact historical logs, enable GDPR crypto-shredding, and permit sealing-key epoch retirement.
/// </summary>
/// <param name="SnapshotRevision">Highest committed revision included in this snapshot.</param>
/// <param name="Epoch">Sealing key epoch used to encrypt <paramref name="EncryptedPayload"/>.</param>
/// <param name="CreatedAtUtcTicks">UTC creation timestamp in ticks.</param>
/// <param name="EncryptedPayload">AEAD-protected binary snapshot frame.</param>
public readonly record struct EncryptedBackingSnapshot(
   long SnapshotRevision,
   uint Epoch,
   long CreatedAtUtcTicks,
   byte[] EncryptedPayload);
