using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;

namespace Beskar.Secrets.Vault;

/// <summary>
/// Adapts any <see cref="ISecretVault"/> (in-memory, single-exe <see cref="SealedFileVault"/>, least-privilege
/// <see cref="Access.ScopedSecretVault"/>, or database-synced <c>SyncedSecretVault</c>) into an <see cref="IKeyRing"/>.
/// Derives uniform 256-bit purpose- and version-bound keys via HKDF-SHA256 from arbitrary versioned vault secrets,
/// enabling <see cref="EnvelopeProtector"/>, <see cref="ChunkedStreamProtector"/>, and <see cref="MacProtector"/>
/// to detect secret rotations (<see cref="NeedsRewrap"/>), decrypt with historical (including expired) secret versions,
/// and re-wrap under the latest secret version.
/// </summary>
public sealed class VaultSecretKeyRing : IKeyRing
{
   private static ReadOnlySpan<byte> DefaultSalt => "Beskar.Secrets.VaultSecretKeyRing.v1"u8;

   private readonly ISecretVault _vault;
   private readonly CipherAlgorithm _algorithm;
   private readonly KeyPurpose _purpose;
   private readonly Lock _saltGate = new();
   private readonly byte[] _domainSalt;
   private readonly bool _leaveOpen;
   private readonly bool _bindAlgorithmInKeyDerivation;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="VaultSecretKeyRing"/> over <paramref name="vault"/>.</summary>
   /// <param name="vault">Backing secret vault storing versioned secret material.</param>
   /// <param name="algorithm">Default AEAD cipher algorithm associated with derived keys.</param>
   /// <param name="purpose">Cryptographic purpose enforced on all derived keys (domain-separated via HKDF info).</param>
   /// <param name="domainSalt">Optional custom HKDF salt for domain separation across environments or tenants.</param>
   /// <param name="leaveOpen">When <see langword="true"/> (default), disposing this adapter does not dispose <paramref name="vault"/>.</param>
   public VaultSecretKeyRing(
      ISecretVault vault,
      CipherAlgorithm algorithm = CipherAlgorithm.Aes256Gcm,
      KeyPurpose purpose = KeyPurpose.EnvelopeEncryption,
      ReadOnlySpan<byte> domainSalt = default,
      bool leaveOpen = true)
      : this(vault, algorithm, purpose, domainSalt, leaveOpen, bindAlgorithmInKeyDerivation: false)
   {
   }

   /// <summary>Initializes a new <see cref="VaultSecretKeyRing"/> over <paramref name="vault"/> with optional algorithm binding in HKDF key derivation.</summary>
   /// <param name="vault">Backing secret vault storing versioned secret material.</param>
   /// <param name="algorithm">Default AEAD cipher algorithm associated with derived keys.</param>
   /// <param name="purpose">Cryptographic purpose enforced on all derived keys (domain-separated via HKDF info).</param>
   /// <param name="domainSalt">Optional custom HKDF salt for domain separation across environments or tenants.</param>
   /// <param name="leaveOpen">When <see langword="true"/>, disposing this adapter does not dispose <paramref name="vault"/>.</param>
   /// <param name="bindAlgorithmInKeyDerivation">When <see langword="true"/>, binds <paramref name="algorithm"/> into the HKDF v2 info context so identical secret material derives distinct keys per cipher algorithm.</param>
   public VaultSecretKeyRing(
      ISecretVault vault,
      CipherAlgorithm algorithm,
      KeyPurpose purpose,
      ReadOnlySpan<byte> domainSalt,
      bool leaveOpen,
      bool bindAlgorithmInKeyDerivation)
   {
      ArgumentNullException.ThrowIfNull(vault);

      if (!algorithm.IsFastDefined())
      {
         throw new ArgumentOutOfRangeException(nameof(algorithm), "Unsupported cipher algorithm.");
      }

      if (!purpose.IsFastDefined())
      {
         throw new ArgumentOutOfRangeException(nameof(purpose), "Unsupported key purpose.");
      }

      _vault = vault;
      _algorithm = algorithm;
      _purpose = purpose;
      _domainSalt = domainSalt.IsEmpty ? DefaultSalt.ToArray() : domainSalt.ToArray();
      _leaveOpen = leaveOpen;
      _bindAlgorithmInKeyDerivation = bindAlgorithmInKeyDerivation;
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> CreateKey(
      string keyName,
      CipherAlgorithm algorithm = CipherAlgorithm.Aes256Gcm,
      KeyPurpose purpose = KeyPurpose.EnvelopeEncryption,
      TimeSpan? lifetime = null)
      => CreateKeyAsync(keyName, algorithm, purpose, lifetime).GetAwaiter().GetResult();

   /// <summary>Asynchronously creates version 1 of a vault-backed key without blocking the calling thread.</summary>
   public async ValueTask<Result<KeyVersionInfo, SecretError>> CreateKeyAsync(
      string keyName,
      CipherAlgorithm algorithm = CipherAlgorithm.Aes256Gcm,
      KeyPurpose purpose = KeyPurpose.EnvelopeEncryption,
      TimeSpan? lifetime = null,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (!algorithm.IsFastDefined() || algorithm != _algorithm)
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedAlgorithm,
            $"VaultSecretKeyRing is bound to algorithm '{_algorithm.ToFastString()}', requested '{algorithm}'."));
      }

      if (purpose != _purpose)
      {
         return new(SecretError.Create(
            SecretErrorCode.InvalidPurpose,
            $"VaultSecretKeyRing is bound to purpose '{_purpose.ToFastString()}', requested '{purpose.ToFastString()}'."));
      }

      using var randomMaterial = SecretLease.CreateRandom(AeadCipher.KeySizeBytes);
      var setResult = await _vault.SetAsync(
         keyName,
         randomMaterial.AsMemory(),
         SecretPutOptions.ForEncryptionKey(timeToLive: lifetime, expectedVersion: 0),
         ct).ConfigureAwait(false);

      if (setResult.Failed)
      {
         return new(setResult.Error);
      }

      var meta = setResult.Success;
      return new(new KeyVersionInfo(meta.Name, meta.Version, _algorithm, _purpose, KeyVersionState.Active, meta.CreatedAt, meta.ExpiresAt));
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> RotateKey(
      string keyName,
      CipherAlgorithm? newAlgorithm = null,
      TimeSpan? lifetime = null)
      => RotateKeyAsync(keyName, newAlgorithm, lifetime).GetAwaiter().GetResult();

   /// <summary>Asynchronously rotates an existing vault-backed key without blocking the calling thread.</summary>
   public async ValueTask<Result<KeyVersionInfo, SecretError>> RotateKeyAsync(
      string keyName,
      CipherAlgorithm? newAlgorithm = null,
      TimeSpan? lifetime = null,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (newAlgorithm.HasValue && (!newAlgorithm.Value.IsFastDefined() || newAlgorithm.Value != _algorithm))
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedAlgorithm,
            $"VaultSecretKeyRing is bound to algorithm '{_algorithm.ToFastString()}', requested '{newAlgorithm.Value}'."));
      }

      var versionsResult = await _vault.GetVersionsAsync(keyName, ct).ConfigureAwait(false);

      if (versionsResult.Failed)
      {
         return new(MapMetadataError(keyName, versionsResult.Error));
      }

      var versions = versionsResult.Success!;

      if (versions.Count == 0)
      {
         return new(SecretError.KeyNotFound(keyName));
      }

      var currentHeadVersion = versions[^1].Version;

      using var randomMaterial = SecretLease.CreateRandom(AeadCipher.KeySizeBytes);
      var setResult = await _vault.SetAsync(
         keyName,
         randomMaterial.AsMemory(),
         SecretPutOptions.ForEncryptionKey(timeToLive: lifetime, expectedVersion: currentHeadVersion),
         ct).ConfigureAwait(false);

      if (setResult.Failed)
      {
         return new(setResult.Error);
      }

      var meta = setResult.Success;
      return new(new KeyVersionInfo(meta.Name, meta.Version, _algorithm, _purpose, KeyVersionState.Active, meta.CreatedAt, meta.ExpiresAt));
   }

   /// <inheritdoc />
   public VoidResult<SecretError> RevokeKey(string keyName, uint version, bool allowRevokeActive = false)
      => RevokeKeyAsync(keyName, version, allowRevokeActive).GetAwaiter().GetResult();

   /// <summary>Asynchronously revokes a vault-backed key version without blocking the calling thread.</summary>
   public async ValueTask<VoidResult<SecretError>> RevokeKeyAsync(
      string keyName,
      uint version,
      bool allowRevokeActive = false,
      CancellationToken ct = default)
   {
      ThrowIfDisposed();

      if (version == 0)
      {
         return new(SecretError.KeyNotFound(keyName, version));
      }

      if (!allowRevokeActive)
      {
         var versionsResult = await _vault.GetVersionsAsync(keyName, ct).ConfigureAwait(false);

         if (versionsResult.Failed)
         {
            return new(MapMetadataError(keyName, versionsResult.Error));
         }

         var versions = versionsResult.Success!;

         if (versions.Count == 0)
         {
            return new(SecretError.KeyNotFound(keyName, version));
         }

         var latest = versions[^1];

         if (version > latest.Version)
         {
            return new(SecretError.KeyNotFound(keyName, version));
         }

         if (!latest.IsDestroyed && !latest.IsDeleted && latest.Version == version)
         {
            return new(SecretError.OperationGuarded(
               $"Refusing to revoke active primary secret key '{keyName}' version {version.ToString(CultureInfo.InvariantCulture)}. Rotate to a new version first, or pass allowRevokeActive: true."));
         }
      }

      var destroyResult = await _vault.DestroyAsync(keyName, version, ct).ConfigureAwait(false);
      return destroyResult.Failed ? new(MapMetadataError(keyName, destroyResult.Error)) : destroyResult;
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportPrimaryKey(
      string keyName,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      ThrowIfDisposed();

      if (destination.Length < AeadCipher.KeySizeBytes)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Destination buffer must be at least 32 bytes."));
      }

      if (expectedPurpose != _purpose)
      {
         return new(SecretError.Create(
            SecretErrorCode.InvalidPurpose,
            $"Secret key '{keyName}' has purpose '{_purpose.ToFastString()}', expected '{expectedPurpose.ToFastString()}'."));
      }

      var readResult = _vault.GetAsync(keyName, version: null).GetAwaiter().GetResult();

      if (readResult.Failed)
      {
         return new(MapReadError(keyName, version: null, readResult.Error));
      }

      using var entry = readResult.Success!;

      if (entry.Lease.Length == 0)
      {
         return new(SecretError.InvalidArgument($"Secret '{keyName}' version {entry.Metadata.Version.ToString(CultureInfo.InvariantCulture)} is empty and cannot derive key material."));
      }

      DeriveKeyBytes(entry.Lease.AsSpan(), keyName, entry.Metadata.Version, destination[..AeadCipher.KeySizeBytes]);

      return new(new KeyVersionInfo(
         entry.Metadata.Name,
         entry.Metadata.Version,
         _algorithm,
         _purpose,
         KeyVersionState.Active,
         entry.Metadata.CreatedAt,
         entry.Metadata.ExpiresAt));
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      string keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
      => ExportKeyVersion(keyName.AsSpan(), version, expectedPurpose, destination);

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      ReadOnlySpan<char> keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      ThrowIfDisposed();

      if (destination.Length < AeadCipher.KeySizeBytes)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Destination buffer must be at least 32 bytes."));
      }

      var nameString = keyName.ToString();

      if (expectedPurpose != _purpose)
      {
         return new(SecretError.Create(
            SecretErrorCode.InvalidPurpose,
            $"Secret key '{nameString}' has purpose '{_purpose.ToFastString()}', expected '{expectedPurpose.ToFastString()}'."));
      }

      var readResult = _vault.GetHistoricalForDecryptionAsync(nameString, version).GetAwaiter().GetResult();

      if (readResult.Failed)
      {
         return new(MapReadError(nameString, version, readResult.Error));
      }

      using var entry = readResult.Success!;

      if (entry.Lease.Length == 0)
      {
         return new(SecretError.InvalidArgument($"Secret '{nameString}' version {entry.Metadata.Version.ToString(CultureInfo.InvariantCulture)} is empty and cannot derive key material."));
      }

      DeriveKeyBytes(entry.Lease.AsSpan(), nameString, entry.Metadata.Version, destination[..AeadCipher.KeySizeBytes]);

      return new(new KeyVersionInfo(
         entry.Metadata.Name,
         entry.Metadata.Version,
         _algorithm,
         _purpose,
         KeyVersionState.DecryptOnly,
         entry.Metadata.CreatedAt,
         entry.Metadata.ExpiresAt));
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> GetPrimaryKeyInfo(string keyName)
   {
      ThrowIfDisposed();

      var metaResult = _vault.GetMetadataAsync(keyName).GetAwaiter().GetResult();

      if (metaResult.Failed)
      {
         return new(MapMetadataError(keyName, metaResult.Error));
      }

      var meta = metaResult.Success;
      return new(new KeyVersionInfo(meta.Name, meta.Version, _algorithm, _purpose, KeyVersionState.Active, meta.CreatedAt, meta.ExpiresAt));
   }

   /// <inheritdoc />
   public IReadOnlyList<KeyVersionInfo> ListKeys()
   {
      ThrowIfDisposed();

      var namesResult = _vault.ListNamesAsync().GetAwaiter().GetResult();

      if (namesResult.Failed)
      {
         return [];
      }

      var results = new List<KeyVersionInfo>();
      var names = namesResult.Success!;

      for (var i = 0; i < names.Count; i++)
      {
         var versionsResult = _vault.GetVersionsAsync(names[i]).GetAwaiter().GetResult();

         if (versionsResult.Failed)
         {
            continue;
         }

         var versions = versionsResult.Success!;
         var latestVersion = versions.Count > 0 ? versions[^1].Version : 0u;

         for (var j = 0; j < versions.Count; j++)
         {
            var meta = versions[j];
            var state = meta.IsDestroyed
               ? KeyVersionState.Revoked
               : meta.Version == latestVersion && !meta.IsDeleted
                  ? KeyVersionState.Active
                  : KeyVersionState.DecryptOnly;

            results.Add(new KeyVersionInfo(meta.Name, meta.Version, _algorithm, _purpose, state, meta.CreatedAt, meta.ExpiresAt));
         }
      }

      return results;
   }

   /// <inheritdoc />
   public bool NeedsRewrap(string keyName, uint version)
   {
      ThrowIfDisposed();

      var metaResult = _vault.GetMetadataAsync(keyName).GetAwaiter().GetResult();
      return metaResult.IsSuccess && metaResult.Success.Version > version;
   }

   /// <inheritdoc />
   public void Dispose()
   {
      var shouldDisposeVault = false;

      lock (_saltGate)
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;
         CryptographicOperations.ZeroMemory(_domainSalt);
         shouldDisposeVault = !_leaveOpen;
      }

      if (shouldDisposeVault)
      {
         _vault.Dispose();
      }
   }

   private void DeriveKeyBytes(
      ReadOnlySpan<byte> secretMaterial,
      string secretName,
      uint version,
      Span<byte> destination)
   {
      var nameByteCount = Encoding.UTF8.GetByteCount(secretName);
      var extraAlgByte = _bindAlgorithmInKeyDerivation ? 1 : 0;
      var infoLen = checked(10 + extraAlgByte + 1 + nameByteCount + 4);
      var info = infoLen <= 256 ? stackalloc byte[infoLen] : new byte[infoLen];

      var offset = 0;

      if (_bindAlgorithmInKeyDerivation)
      {
         "BSK-VSKR2:"u8.CopyTo(info);
         offset = 10;
         info[offset++] = (byte)_algorithm;
      }
      else
      {
         "BSK-VSKR1:"u8.CopyTo(info);
         offset = 10;
      }

      info[offset++] = (byte)_purpose;
      Encoding.UTF8.GetBytes(secretName, info.Slice(offset, nameByteCount));
      offset += nameByteCount;
      BinaryPrimitives.WriteUInt32BigEndian(info.Slice(offset, 4), version);

      lock (_saltGate)
      {
         ThrowIfDisposed();
         KeyDerivation.DeriveSubkey(secretMaterial, _domainSalt, info, destination);
      }
   }

   private static SecretError MapReadError(string keyName, uint? version, SecretError error) => error.Code switch
   {
      SecretErrorCode.NotFound => SecretError.KeyNotFound(keyName, version),
      SecretErrorCode.SecretDestroyed => SecretError.Create(SecretErrorCode.KeyRevoked, error.Message),
      SecretErrorCode.SecretExpired => SecretError.Create(SecretErrorCode.KeyExpired, error.Message),
      _ => error
   };

   private static SecretError MapMetadataError(string keyName, SecretError error) => error.Code switch
   {
      SecretErrorCode.NotFound => SecretError.KeyNotFound(keyName),
      SecretErrorCode.SecretDestroyed => SecretError.Create(SecretErrorCode.KeyRevoked, error.Message),
      _ => error
   };

   private void ThrowIfDisposed()
   {
      if (_disposed)
      {
         throw new ObjectDisposedException(nameof(VaultSecretKeyRing));
      }
   }
}
