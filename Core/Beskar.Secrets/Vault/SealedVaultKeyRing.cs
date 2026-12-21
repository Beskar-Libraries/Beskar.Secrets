using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Vault;

/// <summary>
/// Seal-aware <see cref="IKeyRing"/> facade exposed by <see cref="SealedFileVault"/> that fails closed
/// when sealed and atomically persists key mutations to disk.
/// </summary>
public sealed class SealedVaultKeyRing : IKeyRing
{
   private readonly SealedFileVault _vault;

   internal SealedVaultKeyRing(SealedFileVault vault)
   {
      _vault = vault;
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> CreateKey(
      string keyName,
      CipherAlgorithm algorithm = CipherAlgorithm.Aes256Gcm,
      KeyPurpose purpose = KeyPurpose.EnvelopeEncryption,
      TimeSpan? lifetime = null)
      => _vault.CreateKeyInternal(keyName, algorithm, purpose, lifetime);

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> RotateKey(
      string keyName,
      CipherAlgorithm? newAlgorithm = null,
      TimeSpan? lifetime = null)
      => _vault.RotateKeyInternal(keyName, newAlgorithm, lifetime);

   /// <inheritdoc />
   public VoidResult<SecretError> RevokeKey(string keyName, uint version, bool allowRevokeActive = false)
      => _vault.RevokeKeyInternal(keyName, version, allowRevokeActive);

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportPrimaryKey(
      string keyName,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
      => _vault.ExportPrimaryKeyInternal(keyName, expectedPurpose, destination);

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      string keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
      => _vault.ExportKeyVersionInternal(keyName.AsSpan(), version, expectedPurpose, destination);

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      ReadOnlySpan<char> keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
      => _vault.ExportKeyVersionInternal(keyName, version, expectedPurpose, destination);

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> GetPrimaryKeyInfo(string keyName)
      => _vault.GetPrimaryKeyInfoInternal(keyName);

   /// <inheritdoc />
   public IReadOnlyList<KeyVersionInfo> ListKeys()
      => _vault.ListKeysInternal();

   /// <inheritdoc />
   public bool NeedsRewrap(string keyName, uint version)
      => _vault.NeedsRewrapInternal(keyName, version);

   /// <inheritdoc />
   public void Dispose()
   {
   }
}
