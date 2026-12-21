using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Contracts.Interfaces;

/// <summary>
/// Manages named, versioned cryptographic keys supporting zero-downtime rotation, revocation, and purpose isolation.
/// </summary>
public interface IKeyRing : IDisposable
{
   /// <summary>Creates a new key family with an initial active version (version 1).</summary>
   public Result<KeyVersionInfo, SecretError> CreateKey(
      string keyName,
      CipherAlgorithm algorithm = CipherAlgorithm.Aes256Gcm,
      KeyPurpose purpose = KeyPurpose.EnvelopeEncryption,
      TimeSpan? lifetime = null);

   /// <summary>Rotates an existing key family to a new active version, demoting the previous active version to <see cref="KeyVersionState.DecryptOnly"/>.</summary>
   public Result<KeyVersionInfo, SecretError> RotateKey(
      string keyName,
      CipherAlgorithm? newAlgorithm = null,
      TimeSpan? lifetime = null);

   /// <summary>
   /// Permanently revokes a specific key version and zeroes its key material in memory.
   /// Refuses to revoke the active primary version unless <paramref name="allowRevokeActive"/> is <see langword="true"/>.
   /// </summary>
   public VoidResult<SecretError> RevokeKey(string keyName, uint version, bool allowRevokeActive = false);

   /// <summary>Copies the active primary key material into <paramref name="destination"/> (must be at least 32 bytes) and returns its metadata.</summary>
   public Result<KeyVersionInfo, SecretError> ExportPrimaryKey(
      string keyName,
      KeyPurpose expectedPurpose,
      Span<byte> destination);

   /// <summary>Copies a specific key version's material into <paramref name="destination"/> (must be at least 32 bytes) and returns its metadata.</summary>
   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      string keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination);

   /// <summary>Allocation-free span overload copying a specific key version's material into <paramref name="destination"/>.</summary>
   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      ReadOnlySpan<char> keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
      => ExportKeyVersion(keyName.ToString(), version, expectedPurpose, destination);

   /// <summary>Gets metadata for the currently active primary version of a key family.</summary>
   public Result<KeyVersionInfo, SecretError> GetPrimaryKeyInfo(string keyName);

   /// <summary>Lists metadata for all versions of all keys in the ring.</summary>
   public IReadOnlyList<KeyVersionInfo> ListKeys();

   /// <summary>Returns <see langword="true"/> if the specified key version is older than the current active version.</summary>
   public bool NeedsRewrap(string keyName, uint version);
}
