using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Synced.Vault;

/// <summary>
/// <see cref="IKeyRing"/> facade exposed by <see cref="SyncedSecretVault"/> that serves key exports and checks
/// locally from RAM at memory speed while persisting key mutations to the backing store and broadcasting invalidations.
/// </summary>
public sealed class SyncedVaultKeyRing : IKeyRing
{
   private readonly SyncedSecretVault _vault;

   internal SyncedVaultKeyRing(SyncedSecretVault vault)
   {
      _vault = vault;
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> CreateKey(
      string keyName,
      CipherAlgorithm algorithm = CipherAlgorithm.Aes256Gcm,
      KeyPurpose purpose = KeyPurpose.EnvelopeEncryption,
      TimeSpan? lifetime = null)
      => _vault.CreateKeyAsync(keyName, algorithm, purpose, lifetime).GetAwaiter().GetResult();

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> RotateKey(
      string keyName,
      CipherAlgorithm? newAlgorithm = null,
      TimeSpan? lifetime = null)
      => _vault.RotateKeyAsync(keyName, newAlgorithm, lifetime).GetAwaiter().GetResult();

   /// <inheritdoc />
   public VoidResult<SecretError> RevokeKey(string keyName, uint version, bool allowRevokeActive = false)
      => _vault.RevokeKeyAsync(keyName, version, allowRevokeActive).GetAwaiter().GetResult();

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportPrimaryKey(
      string keyName,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
      => !_vault.IsStarted
         ? new(SyncedSecretVault.CreateNotStartedError())
         : _vault.LocalKeyRing.ExportPrimaryKey(keyName, expectedPurpose, destination);

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      string keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
      => !_vault.IsStarted
         ? new(SyncedSecretVault.CreateNotStartedError())
         : _vault.LocalKeyRing.ExportKeyVersion(keyName, version, expectedPurpose, destination);

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      ReadOnlySpan<char> keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
      => !_vault.IsStarted
         ? new(SyncedSecretVault.CreateNotStartedError())
         : _vault.LocalKeyRing.ExportKeyVersion(keyName, version, expectedPurpose, destination);

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> GetPrimaryKeyInfo(string keyName)
      => !_vault.IsStarted
         ? new(SyncedSecretVault.CreateNotStartedError())
         : _vault.LocalKeyRing.GetPrimaryKeyInfo(keyName);

   /// <inheritdoc />
   public IReadOnlyList<KeyVersionInfo> ListKeys()
      => !_vault.IsStarted
         ? []
         : _vault.LocalKeyRing.ListKeys();

   /// <inheritdoc />
   public bool NeedsRewrap(string keyName, uint version)
      => _vault.IsStarted && _vault.LocalKeyRing.NeedsRewrap(keyName, version);

   /// <inheritdoc />
   public void Dispose()
   {
   }
}
