namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Options controlling expiration, optimistic concurrency, version retention, and non-sensitive tags when writing a secret.
/// </summary>
/// <param name="TimeToLive">Optional relative lifetime after which the secret version expires.</param>
/// <param name="ExpectedVersion">Optional compare-and-swap expected current version (use 0 to require creation only).</param>
/// <param name="MaxVersions">Optional maximum retained versions per secret (0 means unlimited; older versions are zeroed and pruned).</param>
/// <param name="Tags">Optional non-sensitive key/value tags attached to this secret version.</param>
public readonly record struct SecretPutOptions(
   TimeSpan? TimeToLive = null,
   uint? ExpectedVersion = null,
   int MaxVersions = 0,
   IReadOnlyDictionary<string, string>? Tags = null)
{
   /// <summary>
   /// Reserved metadata tag marking a secret whose historical versions must never be auto-pruned via <see cref="MaxVersions"/>
   /// (for example, BYOK encryption secrets used with <c>VaultSecretKeyRing</c>).
   /// </summary>
   public const string RetainAllVersionsTag = "beskar.retain-versions";

   /// <summary>
   /// Creates safe <see cref="SecretPutOptions"/> for a secret used as encryption key material,
   /// enforcing unlimited version retention (<c>MaxVersions = 0</c>) and tagging it with <see cref="RetainAllVersionsTag"/>
   /// so future rotations cannot accidentally prune historical decryption versions.
   /// </summary>
   public static SecretPutOptions ForEncryptionKey(
      TimeSpan? timeToLive = null,
      uint? expectedVersion = null,
      IReadOnlyDictionary<string, string>? tags = null)
   {
      var merged = new Dictionary<string, string>(
         (tags?.Count ?? 0) + 1,
         StringComparer.Ordinal);

      if (tags is not null)
      {
         foreach (var pair in tags)
         {
            merged[pair.Key] = pair.Value;
         }
      }

      merged[RetainAllVersionsTag] = "true";
      return new SecretPutOptions(timeToLive, expectedVersion, MaxVersions: 0, Tags: merged);
   }
}
