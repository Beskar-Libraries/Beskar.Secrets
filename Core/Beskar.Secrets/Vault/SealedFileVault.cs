using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using Beskar.Memory.Buffers;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Memory.Writers;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Keys;

namespace Beskar.Secrets.Vault;

/// <summary>
/// Single-file, crash-safe encrypted vault (<c>BSKV</c> v2) engineered for single-exe deployments.
/// Supports passphrase, raw master-key, and M-of-N Shamir threshold unsealing, OS-pinned unseal and master keys,
/// brute-force unseal lockout, monotonic file generation anti-rollback binding, instant passphrase/VMK rotation,
/// transactional RAM rollback on I/O failure, automatic <c>.bak</c> previous-generation backups, owner-only POSIX
/// file permissions, fail-closed sealing, and atomic flush + replace commits.
/// </summary>
public sealed class SealedFileVault : ISecretVault
{
   private const uint VaultMagic = 0x42534B56;
   private const byte VaultFormatVersion = 2;
   private const byte SealModeMasterKey = 1;
   private const byte SealModePassphrase = 2;
   private const byte SealModeShamir = 3;
   private const int SaltSizeBytes = 32;

   private const int MinPassphraseIterations = 1_000;
   private const int MaxPassphraseIterations = 10_000_000;
   private const long MaxVaultFileBytes = 256L * 1024 * 1024;

   private const int HeaderSizeBytes =
      4 +
      1 +
      1 +
      1 +
      8 +
      4 +
      SaltSizeBytes +
      AeadCipher.NonceSizeBytes +
      AeadCipher.KeySizeBytes +
      AeadCipher.TagSizeBytes +
      AeadCipher.NonceSizeBytes +
      AeadCipher.TagSizeBytes +
      4;

   private readonly SealedFileVaultOptions _options;
   private readonly Lock _gate = new();
   private readonly InMemorySecretVault _secrets;
   private readonly InMemoryKeyRing _keyRing;
   private readonly SealedVaultKeyRing _keyRingFacade;
   private readonly List<SecretLease> _stagedShamirShares = [];

   private byte _sealMode;
   private ulong _generation;
   private int _kdfIterations;
   private byte[]? _kdfSalt;
   private PinnedSecretBuffer? _unsealKek;
   private PinnedSecretBuffer? _vaultMasterKey;
   private int _failedUnsealAttempts;
   private DateTimeOffset? _lockedOutUntil;
   private bool _isUnsealed;
   private bool _disposed;

   /// <summary>Initializes a new sealed <see cref="SealedFileVault"/> bound to <see cref="SealedFileVaultOptions.FilePath"/>.</summary>
   public SealedFileVault(SealedFileVaultOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);
      ArgumentException.ThrowIfNullOrWhiteSpace(options.FilePath);

      if (!options.Algorithm.IsFastDefined())
      {
         throw new ArgumentOutOfRangeException(nameof(options), "Unsupported vault cipher algorithm.");
      }

      ArgumentOutOfRangeException.ThrowIfLessThan(options.PassphraseIterations, MinPassphraseIterations);
      ArgumentOutOfRangeException.ThrowIfGreaterThan(options.PassphraseIterations, MaxPassphraseIterations);

      _options = options;
      _secrets = new InMemorySecretVault(options.TimeProvider, options.AuditSink);
      _keyRing = new InMemoryKeyRing(options.TimeProvider, options.AuditSink);
      _keyRingFacade = new SealedVaultKeyRing(this);
   }

   /// <summary>Gets a value indicating whether the vault is currently sealed.</summary>
   public bool IsSealed
   {
      get
      {
         lock (_gate)
         {
            return !_isUnsealed;
         }
      }
   }

   /// <summary>Gets the monotonic committed generation counter of this vault file (increments on every atomic write).</summary>
   public ulong Generation
   {
      get
      {
         lock (_gate)
         {
            return _generation;
         }
      }
   }

   /// <summary>
   /// Gets the backup file path (<c>&lt;FilePath&gt;.bak</c>) storing the immediately preceding committed generation
   /// when <see cref="SealedFileVaultOptions.MaintainBackupFile"/> is enabled.
   /// </summary>
   public string BackupFilePath => $"{_options.FilePath}.bak";

   /// <summary>Gets the seal-aware, auto-persisting <see cref="IKeyRing"/> stored inside this vault file.</summary>
   public IKeyRing KeyRing => _keyRingFacade;

   /// <summary>
   /// Initializes a brand-new encrypted vault file protected by a passphrase and leaves it unsealed.
   /// Refuses to overwrite an existing vault file unless <paramref name="overwriteExisting"/> is <see langword="true"/>.
   /// </summary>
   public VoidResult<SecretError> InitializeWithPassphrase(
      ReadOnlySpan<char> passphrase,
      bool overwriteExisting = false)
   {
      if (passphrase.IsEmpty)
      {
         return new(SecretError.InvalidArgument("Passphrase must not be empty."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!overwriteExisting && File.Exists(_options.FilePath))
         {
            SecretMetrics.RecordGuardedOperation("vault_overwrite_blocked");
            EmitAudit(SecretAuditAction.OperationGuarded, _options.FilePath, 0, succeeded: false, SecretErrorCode.OperationGuarded);
            return new(SecretError.OperationGuarded(
               $"Vault file '{_options.FilePath}' already exists. Unseal the existing vault instead of re-initializing, or pass overwriteExisting: true explicitly."));
         }

         ClearSensitiveStateLocked();

         var salt = new byte[SaltSizeBytes];
         RandomNumberGenerator.Fill(salt);

         var unsealKek = PinnedSecretBuffer.Allocate(AeadCipher.KeySizeBytes, attemptOsLock: true);
         PinnedSecretBuffer? vmk = null;

         try
         {
            vmk = PinnedSecretBuffer.CreateRandom(AeadCipher.KeySizeBytes, attemptOsLock: true);
            KeyDerivation.DeriveKeyFromPassphrase(passphrase, salt, _options.PassphraseIterations, unsealKek.AsMutableSpan());
         }
         catch
         {
            unsealKek.Dispose();
            vmk?.Dispose();
            throw;
         }

         _sealMode = SealModePassphrase;
         _generation = ResolveInitialGenerationBase();
         _kdfIterations = _options.PassphraseIterations;
         _kdfSalt = salt;
         _unsealKek = unsealKek;
         _vaultMasterKey = vmk;
         _isUnsealed = true;

         var persistResult = PersistAtomicLocked();

         if (persistResult.Failed)
         {
            ClearSensitiveStateLocked();
            return persistResult;
         }

         EmitAudit(SecretAuditAction.VaultUnsealed, _options.FilePath, GetAuditGeneration(), succeeded: true);
         return new();
      }
   }

   /// <summary>
   /// Initializes a brand-new encrypted vault file protected by a raw 32-byte master key and leaves it unsealed.
   /// Refuses to overwrite an existing vault file unless <paramref name="overwriteExisting"/> is <see langword="true"/>.
   /// </summary>
   public VoidResult<SecretError> InitializeWithMasterKey(
      ReadOnlySpan<byte> masterKey,
      bool overwriteExisting = false)
   {
      if (masterKey.Length != AeadCipher.KeySizeBytes)
      {
         return new(SecretError.InvalidArgument("Master key must be exactly 32 bytes."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!overwriteExisting && File.Exists(_options.FilePath))
         {
            SecretMetrics.RecordGuardedOperation("vault_overwrite_blocked");
            EmitAudit(SecretAuditAction.OperationGuarded, _options.FilePath, 0, succeeded: false, SecretErrorCode.OperationGuarded);
            return new(SecretError.OperationGuarded(
               $"Vault file '{_options.FilePath}' already exists. Unseal the existing vault instead of re-initializing, or pass overwriteExisting: true explicitly."));
         }

         ClearSensitiveStateLocked();

         _sealMode = SealModeMasterKey;
         _generation = ResolveInitialGenerationBase();
         _kdfIterations = 0;
         _kdfSalt = new byte[SaltSizeBytes];
         _unsealKek = PinnedSecretBuffer.CopyFrom(masterKey, attemptOsLock: true);
         _vaultMasterKey = PinnedSecretBuffer.CreateRandom(AeadCipher.KeySizeBytes, attemptOsLock: true);
         _isUnsealed = true;

         var persistResult = PersistAtomicLocked();

         if (persistResult.Failed)
         {
            ClearSensitiveStateLocked();
            return persistResult;
         }

         EmitAudit(SecretAuditAction.VaultUnsealed, _options.FilePath, GetAuditGeneration(), succeeded: true);
         return new();
      }
   }

   /// <summary>
   /// Initializes a brand-new encrypted vault file protected by M-of-N Shamir threshold key shares.
   /// Returns <paramref name="totalShares"/> disposable <see cref="SecretLease"/> shares; any
   /// <paramref name="threshold"/> distinct shares unseal the vault via <see cref="SubmitUnsealShare"/>.
   /// Refuses to overwrite an existing vault file unless <paramref name="overwriteExisting"/> is <see langword="true"/>.
   /// </summary>
   public Result<SecretLease[], SecretError> InitializeWithShamir(
      int totalShares,
      int threshold,
      bool overwriteExisting = false)
   {
      Span<byte> rootKey = stackalloc byte[AeadCipher.KeySizeBytes];
      RandomNumberGenerator.Fill(rootKey);

      try
      {
         var splitResult = ShamirSecretSharing.Split(rootKey, totalShares, threshold);

         if (splitResult.Failed)
         {
            return splitResult;
         }

         lock (_gate)
         {
            ThrowIfDisposed();

            if (!overwriteExisting && File.Exists(_options.FilePath))
            {
               foreach (var share in splitResult.Success!)
               {
                  share.Dispose();
               }

               SecretMetrics.RecordGuardedOperation("vault_overwrite_blocked");
               EmitAudit(SecretAuditAction.OperationGuarded, _options.FilePath, 0, succeeded: false, SecretErrorCode.OperationGuarded);
               return new(SecretError.OperationGuarded(
                  $"Vault file '{_options.FilePath}' already exists. Unseal the existing vault instead of re-initializing, or pass overwriteExisting: true explicitly."));
            }

            ClearSensitiveStateLocked();

            _sealMode = SealModeShamir;
            _generation = ResolveInitialGenerationBase();
            _kdfIterations = 0;
            _kdfSalt = new byte[SaltSizeBytes];
            _unsealKek = PinnedSecretBuffer.CopyFrom(rootKey, attemptOsLock: true);
            _vaultMasterKey = PinnedSecretBuffer.CreateRandom(AeadCipher.KeySizeBytes, attemptOsLock: true);
            _isUnsealed = true;

            var persistResult = PersistAtomicLocked();

            if (persistResult.Failed)
            {
               ClearSensitiveStateLocked();

               foreach (var share in splitResult.Success!)
               {
                  share.Dispose();
               }

               return new(persistResult.Error);
            }

            EmitAudit(SecretAuditAction.VaultUnsealed, _options.FilePath, GetAuditGeneration(), succeeded: true);
            return splitResult;
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(rootKey);
      }
   }

   /// <summary>
   /// Submits one Shamir share toward unsealing a Shamir-sealed vault file.
   /// Automatically reconstructs the unseal key, unseals the vault, and zeroes all staged shares once threshold is reached.
   /// </summary>
   public Result<UnsealProgress, SecretError> SubmitUnsealShare(SecretLease share)
   {
      ArgumentNullException.ThrowIfNull(share);

      UnsealProgress completedProgress = default;
      var unsealedNow = false;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_isUnsealed)
         {
            return new(new UnsealProgress(0, 0, IsUnsealed: true));
         }

         var lockoutError = CheckLockoutLocked();

         if (lockoutError.Failed)
         {
            return new(lockoutError.Error);
         }

         var inspect = ShamirSecretSharing.InspectShare(share.AsSpan());

         if (inspect.Failed)
         {
            RecordFailedUnsealLocked();
            EmitAudit(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, inspect.Error.Code);
            return new(inspect.Error);
         }

         var info = inspect.Success;

         if (info.SecretLength != AeadCipher.KeySizeBytes)
         {
            RecordFailedUnsealLocked();
            EmitAudit(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.InvalidUnsealKey);
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Shamir unseal share secret length must be 32 bytes."));
         }

         if (_stagedShamirShares.Count > 0)
         {
            var first = ShamirSecretSharing.InspectShare(_stagedShamirShares[0].AsSpan()).Success;

            if (info.Threshold != first.Threshold || info.TotalShares != first.TotalShares)
            {
               RecordFailedUnsealLocked();
               EmitAudit(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.InvalidUnsealKey);
               return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Submitted Shamir share does not match staged share threshold or total share count."));
            }
         }

         for (var i = 0; i < _stagedShamirShares.Count; i++)
         {
            var existing = ShamirSecretSharing.InspectShare(_stagedShamirShares[i].AsSpan()).Success;

            if (existing.Index == info.Index)
            {
               return new(SecretError.InvalidArgument($"Shamir share index {info.Index.ToString(CultureInfo.InvariantCulture)} has already been submitted."));
            }
         }

         _stagedShamirShares.Add(SecretLease.CopyFrom(share.AsSpan()));

         if (_stagedShamirShares.Count < info.Threshold)
         {
            return new(new UnsealProgress(_stagedShamirShares.Count, info.Threshold, IsUnsealed: false));
         }

         try
         {
            var combineResult = ShamirSecretSharing.Combine(_stagedShamirShares);

            if (combineResult.Failed)
            {
               RecordFailedUnsealLocked();
               EmitAudit(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, combineResult.Error.Code);
               return new(combineResult.Error);
            }

            using var reconstructedKey = combineResult.Success!;
            var readResult = ReadVaultFileBytesLocked();

            if (readResult.Failed)
            {
               return new(readResult.Error);
            }

            var unsealResult = UnsealFromBytesLocked(readResult.Success!, passphrase: default, rawMasterKey: reconstructedKey.AsSpan(), expectedMode: SealModeShamir);

            if (unsealResult.Failed)
            {
               return new(unsealResult.Error);
            }

            completedProgress = new UnsealProgress(info.Threshold, info.Threshold, IsUnsealed: true);
            unsealedNow = true;
         }
         finally
         {
            ClearStagedShamirSharesLocked();
         }
      }

      if (unsealedNow)
      {
         _secrets.NotifyActiveSecrets();
      }

      return new(completedProgress);
   }

   /// <summary>Clears and zeroes any partially submitted Shamir unseal shares.</summary>
   public void ResetUnsealProgress()
   {
      lock (_gate)
      {
         ClearStagedShamirSharesLocked();
      }
   }

   /// <summary>Unseals an existing passphrase-protected vault file from disk and loads its secrets and key ring.</summary>
   public VoidResult<SecretError> UnsealWithPassphrase(ReadOnlySpan<char> passphrase)
   {
      if (passphrase.IsEmpty)
      {
         return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Passphrase must not be empty."));
      }

      var unsealedNow = false;
      VoidResult<SecretError> result;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_isUnsealed)
         {
            return new();
         }

         var lockoutError = CheckLockoutLocked();

         if (lockoutError.Failed)
         {
            return lockoutError;
         }

         var readResult = ReadVaultFileBytesLocked();

         if (readResult.Failed)
         {
            return new(readResult.Error);
         }

         result = UnsealFromBytesLocked(readResult.Success!, passphrase, rawMasterKey: default, expectedMode: SealModePassphrase);
         unsealedNow = result.IsSuccess;
      }

      if (unsealedNow)
      {
         _secrets.NotifyActiveSecrets();
      }

      return result;
   }

   /// <summary>Unseals an existing master-key-protected vault file from disk and loads its secrets and key ring.</summary>
   public VoidResult<SecretError> UnsealWithMasterKey(ReadOnlySpan<byte> masterKey)
   {
      if (masterKey.Length != AeadCipher.KeySizeBytes)
      {
         return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Master key must be exactly 32 bytes."));
      }

      var unsealedNow = false;
      VoidResult<SecretError> result;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_isUnsealed)
         {
            return new();
         }

         var lockoutError = CheckLockoutLocked();

         if (lockoutError.Failed)
         {
            return lockoutError;
         }

         var readResult = ReadVaultFileBytesLocked();

         if (readResult.Failed)
         {
            return new(readResult.Error);
         }

         result = UnsealFromBytesLocked(readResult.Success!, passphrase: default, rawMasterKey: masterKey, expectedMode: SealModeMasterKey);
         unsealedNow = result.IsSuccess;
      }

      if (unsealedNow)
      {
         _secrets.NotifyActiveSecrets();
      }

      return result;
   }

   /// <summary>Rotates the vault's unseal passphrase without regenerating keys or losing secret versions.</summary>
   public VoidResult<SecretError> RotatePassphrase(ReadOnlySpan<char> newPassphrase)
   {
      if (newPassphrase.IsEmpty)
      {
         return new(SecretError.InvalidArgument("New passphrase must not be empty."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed || _vaultMasterKey is null)
         {
            return new(SecretError.VaultSealed());
         }

         var previousSealMode = _sealMode;
         var previousIterations = _kdfIterations;
         var previousSalt = _kdfSalt;
         var previousUnsealKek = _unsealKek;

         var newSalt = new byte[SaltSizeBytes];
         RandomNumberGenerator.Fill(newSalt);

         var newUnsealKek = PinnedSecretBuffer.Allocate(AeadCipher.KeySizeBytes, attemptOsLock: true);

         try
         {
            KeyDerivation.DeriveKeyFromPassphrase(newPassphrase, newSalt, _options.PassphraseIterations, newUnsealKek.AsMutableSpan());
         }
         catch
         {
            newUnsealKek.Dispose();
            throw;
         }

         _sealMode = SealModePassphrase;
         _kdfIterations = _options.PassphraseIterations;
         _kdfSalt = newSalt;
         _unsealKek = newUnsealKek;

         var persistResult = PersistAtomicLocked();

         if (persistResult.Failed)
         {
            _sealMode = previousSealMode;
            _kdfIterations = previousIterations;
            _kdfSalt = previousSalt;
            _unsealKek = previousUnsealKek;
            newUnsealKek.Dispose();
            return persistResult;
         }

         previousUnsealKek?.Dispose();

         if (previousSalt is not null)
         {
            CryptographicOperations.ZeroMemory(previousSalt);
         }

         EmitAudit(SecretAuditAction.VaultMasterKeyRotated, _options.FilePath, GetAuditGeneration(), succeeded: true);
         return new();
      }
   }

   /// <summary>Generates a fresh 256-bit internal Vault Master Key (VMK) and re-encrypts the entire vault file atomically.</summary>
   public VoidResult<SecretError> RotateVaultMasterKey()
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed || _vaultMasterKey is null)
         {
            return new(SecretError.VaultSealed());
         }

         var previousVmk = _vaultMasterKey;
         var freshVmk = PinnedSecretBuffer.CreateRandom(AeadCipher.KeySizeBytes, attemptOsLock: true);

         _vaultMasterKey = freshVmk;

         var persistResult = PersistAtomicLocked();

         if (persistResult.Failed)
         {
            _vaultMasterKey = previousVmk;
            freshVmk.Dispose();
            return persistResult;
         }

         previousVmk.Dispose();
         EmitAudit(SecretAuditAction.VaultMasterKeyRotated, _options.FilePath, GetAuditGeneration(), succeeded: true);
         return new();
      }
   }

   /// <summary>
   /// Immediately seals the vault and zeroes all in-memory secrets, keys, staged Shamir shares, and unseal credentials.
   /// Subsequent operations fail closed with <see cref="SecretErrorCode.VaultSealed"/>.
   /// </summary>
   public void Seal()
   {
      List<SecretChangeEvent>? removedEvents;
      uint currentGen;

      lock (_gate)
      {
         ClearStagedShamirSharesLocked();

         if (!_isUnsealed)
         {
            return;
         }

         currentGen = GetAuditGeneration();
         ClearSensitiveStateLocked(out removedEvents);
      }

      EmitAudit(SecretAuditAction.VaultSealed, _options.FilePath, currentGen, succeeded: true);

      if (removedEvents is { Count: > 0 })
      {
         _secrets.NotifyDeferredBatch(removedEvents);
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretEntry, SecretError>> GetAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, name, version ?? 0, succeeded: false, SecretErrorCode.VaultSealed);
            return ValueTask.FromResult<Result<SecretEntry, SecretError>>(new(SecretError.VaultSealed()));
         }

         return ValueTask.FromResult(_secrets.Get(name, version));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretEntry, SecretError>> GetHistoricalForDecryptionAsync(
      string name,
      uint version,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, name, version, succeeded: false, SecretErrorCode.VaultSealed);
            return ValueTask.FromResult<Result<SecretEntry, SecretError>>(new(SecretError.VaultSealed()));
         }

         return ValueTask.FromResult(_secrets.Get(name, version, includeExpired: true));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretMetadata, SecretError>> SetAsync(
      string name,
      ReadOnlyMemory<byte> value,
      SecretPutOptions options = default,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      Result<SecretMetadata, SecretError> setResult;
      SecretChangeEvent? pendingEvent;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, name, 0, succeeded: false, SecretErrorCode.VaultSealed);
            return ValueTask.FromResult<Result<SecretMetadata, SecretError>>(new(SecretError.VaultSealed()));
         }

         using var rollback = _secrets.ExportBinarySnapshot();
         setResult = _secrets.SetDeferred(name, value.Span, options, out pendingEvent);

         if (setResult.Failed)
         {
            return ValueTask.FromResult(setResult);
         }

         var persistResult = PersistAtomicLocked();

         if (persistResult.Failed)
         {
            _secrets.RestoreBinarySnapshot(rollback.AsSpan());
            return ValueTask.FromResult<Result<SecretMetadata, SecretError>>(new(persistResult.Error));
         }
      }

      if (pendingEvent.HasValue)
      {
         _secrets.NotifyDeferred(pendingEvent.Value);
      }

      return ValueTask.FromResult(setResult);
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> DeleteAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      SecretChangeEvent? pendingEvent;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, name, 0, succeeded: false, SecretErrorCode.VaultSealed);
            return ValueTask.FromResult<VoidResult<SecretError>>(new(SecretError.VaultSealed()));
         }

         using var rollback = _secrets.ExportBinarySnapshot();
         var delResult = _secrets.DeleteDeferred(name, out pendingEvent);

         if (delResult.Failed)
         {
            return ValueTask.FromResult(delResult);
         }

         var persistResult = PersistAtomicLocked();

         if (persistResult.Failed)
         {
            _secrets.RestoreBinarySnapshot(rollback.AsSpan());
            return ValueTask.FromResult(persistResult);
         }
      }

      if (pendingEvent.HasValue)
      {
         _secrets.NotifyDeferred(pendingEvent.Value);
      }

      return ValueTask.FromResult<VoidResult<SecretError>>(new());
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> UndeleteAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      SecretChangeEvent? pendingEvent;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, name, 0, succeeded: false, SecretErrorCode.VaultSealed);
            return ValueTask.FromResult<VoidResult<SecretError>>(new(SecretError.VaultSealed()));
         }

         using var rollback = _secrets.ExportBinarySnapshot();
         var result = _secrets.UndeleteDeferred(name, out pendingEvent);

         if (result.Failed)
         {
            return ValueTask.FromResult(result);
         }

         var persistResult = PersistAtomicLocked();

         if (persistResult.Failed)
         {
            _secrets.RestoreBinarySnapshot(rollback.AsSpan());
            return ValueTask.FromResult(persistResult);
         }
      }

      if (pendingEvent.HasValue)
      {
         _secrets.NotifyDeferred(pendingEvent.Value);
      }

      return ValueTask.FromResult<VoidResult<SecretError>>(new());
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> DestroyAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      SecretChangeEvent? pendingEvent;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, name, version ?? 0, succeeded: false, SecretErrorCode.VaultSealed);
            return ValueTask.FromResult<VoidResult<SecretError>>(new(SecretError.VaultSealed()));
         }

         using var rollback = _secrets.ExportBinarySnapshot();
         var result = _secrets.DestroyDeferred(name, version, out pendingEvent);

         if (result.Failed)
         {
            return ValueTask.FromResult(result);
         }

         var persistResult = PersistAtomicLocked();

         if (persistResult.Failed)
         {
            _secrets.RestoreBinarySnapshot(rollback.AsSpan());
            return ValueTask.FromResult(persistResult);
         }
      }

      if (pendingEvent.HasValue)
      {
         _secrets.NotifyDeferred(pendingEvent.Value);
      }

      return ValueTask.FromResult<VoidResult<SecretError>>(new());
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretMetadata, SecretError>> GetMetadataAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, name, 0, succeeded: false, SecretErrorCode.VaultSealed);
            return ValueTask.FromResult<Result<SecretMetadata, SecretError>>(new(SecretError.VaultSealed()));
         }

         return ValueTask.FromResult(_secrets.GetMetadata(name));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<IReadOnlyList<SecretMetadata>, SecretError>> GetVersionsAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, name, 0, succeeded: false, SecretErrorCode.VaultSealed);
            return ValueTask.FromResult<Result<IReadOnlyList<SecretMetadata>, SecretError>>(new(SecretError.VaultSealed()));
         }

         return ValueTask.FromResult(_secrets.GetVersions(name));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<IReadOnlyList<string>, SecretError>> ListNamesAsync(
      string? prefix = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, prefix ?? "*", 0, succeeded: false, SecretErrorCode.VaultSealed);
            return ValueTask.FromResult<Result<IReadOnlyList<string>, SecretError>>(new(SecretError.VaultSealed()));
         }

         return ValueTask.FromResult<Result<IReadOnlyList<string>, SecretError>>(new(_secrets.ListNames(prefix)));
      }
   }

   /// <inheritdoc />
   public IDisposable Subscribe(ISecretChangeObserver observer)
      => _secrets.Subscribe(observer);

   /// <inheritdoc />
   public void Dispose()
   {
      lock (_gate)
      {
         if (_disposed)
         {
            return;
         }

         ClearStagedShamirSharesLocked();
         ClearSensitiveStateLocked();
         _disposed = true;
         _secrets.Dispose();
         _keyRing.Dispose();
      }
   }

   internal Result<KeyVersionInfo, SecretError> CreateKeyInternal(
      string keyName,
      CipherAlgorithm algorithm,
      KeyPurpose purpose,
      TimeSpan? lifetime)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, keyName, 0, succeeded: false, SecretErrorCode.VaultSealed);
            return new(SecretError.VaultSealed());
         }

         using var rollback = _keyRing.ExportBinarySnapshot();
         var result = _keyRing.CreateKey(keyName, algorithm, purpose, lifetime);

         if (result.Failed)
         {
            return result;
         }

         var persist = PersistAtomicLocked();

         if (persist.Failed)
         {
            _keyRing.RestoreBinarySnapshot(rollback.AsSpan());
            return new(persist.Error);
         }

         return result;
      }
   }

   internal Result<KeyVersionInfo, SecretError> RotateKeyInternal(
      string keyName,
      CipherAlgorithm? newAlgorithm,
      TimeSpan? lifetime)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, keyName, 0, succeeded: false, SecretErrorCode.VaultSealed);
            return new(SecretError.VaultSealed());
         }

         using var rollback = _keyRing.ExportBinarySnapshot();
         var result = _keyRing.RotateKey(keyName, newAlgorithm, lifetime);

         if (result.Failed)
         {
            return result;
         }

         var persist = PersistAtomicLocked();

         if (persist.Failed)
         {
            _keyRing.RestoreBinarySnapshot(rollback.AsSpan());
            return new(persist.Error);
         }

         return result;
      }
   }

   internal VoidResult<SecretError> RevokeKeyInternal(string keyName, uint version, bool allowRevokeActive)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, keyName, version, succeeded: false, SecretErrorCode.VaultSealed);
            return new(SecretError.VaultSealed());
         }

         using var rollback = _keyRing.ExportBinarySnapshot();
         var result = _keyRing.RevokeKey(keyName, version, allowRevokeActive);

         if (result.Failed)
         {
            return result;
         }

         var persist = PersistAtomicLocked();

         if (persist.Failed)
         {
            _keyRing.RestoreBinarySnapshot(rollback.AsSpan());
            return persist;
         }

         return new();
      }
   }

   internal Result<KeyVersionInfo, SecretError> ExportPrimaryKeyInternal(
      string keyName,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, keyName, 0, succeeded: false, SecretErrorCode.VaultSealed);
            return new(SecretError.VaultSealed());
         }

         return _keyRing.ExportPrimaryKey(keyName, expectedPurpose, destination);
      }
   }

   internal Result<KeyVersionInfo, SecretError> ExportKeyVersionInternal(
      ReadOnlySpan<char> keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, keyName.ToString(), version, succeeded: false, SecretErrorCode.VaultSealed);
            return new(SecretError.VaultSealed());
         }

         return _keyRing.ExportKeyVersion(keyName, version, expectedPurpose, destination);
      }
   }

   internal Result<KeyVersionInfo, SecretError> GetPrimaryKeyInfoInternal(string keyName)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            EmitAudit(SecretAuditAction.AccessDenied, keyName, 0, succeeded: false, SecretErrorCode.VaultSealed);
            return new(SecretError.VaultSealed());
         }

         return _keyRing.GetPrimaryKeyInfo(keyName);
      }
   }

   internal IReadOnlyList<KeyVersionInfo> ListKeysInternal()
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            return [];
         }

         return _keyRing.ListKeys();
      }
   }

   internal bool NeedsRewrapInternal(string keyName, uint version)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            return false;
         }

         return _keyRing.NeedsRewrap(keyName, version);
      }
   }

   private Result<byte[], SecretError> ReadVaultFileBytesLocked()
   {
      if (!File.Exists(_options.FilePath))
      {
         return new(SecretError.NotFound(_options.FilePath));
      }

      try
      {
         var info = new FileInfo(_options.FilePath);

         if (info.Length > MaxVaultFileBytes)
         {
            return new(SecretError.CorruptedData("Sealed vault file exceeds maximum supported size."));
         }

         return new(File.ReadAllBytes(_options.FilePath));
      }
      catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
      {
         return new(SecretError.StorageFailure($"Failed to read sealed vault file '{_options.FilePath}': {ex.Message}"));
      }
   }

   private VoidResult<SecretError> UnsealFromBytesLocked(
      ReadOnlySpan<byte> fileBytes,
      ReadOnlySpan<char> passphrase,
      ReadOnlySpan<byte> rawMasterKey,
      byte expectedMode)
   {
      if (fileBytes.Length < HeaderSizeBytes)
      {
         return new(SecretError.CorruptedData("Vault file is truncated."));
      }

      var reader = new ByteReader(fileBytes);
      var magic = reader.ReadBigEndian<uint>();

      if (magic != VaultMagic)
      {
         return new(SecretError.CorruptedData("Invalid vault file magic header."));
      }

      var formatVersion = reader.ReadByte();

      if (formatVersion != VaultFormatVersion)
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedVersion,
            $"Unsupported vault file version {formatVersion.ToString(CultureInfo.InvariantCulture)}."));
      }

      var algorithm = (CipherAlgorithm)reader.ReadByte();

      if (!algorithm.IsFastDefined())
      {
         return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported cipher algorithm in vault file header."));
      }

      var sealMode = reader.ReadByte();
      var fileGeneration = reader.ReadBigEndian<ulong>();
      var iterations = reader.ReadBigEndian<int>();
      var salt = reader.ReadBytes(SaltSizeBytes);
      var vmkNonce = reader.ReadBytes(AeadCipher.NonceSizeBytes);
      var wrappedVmk = reader.ReadBytes(AeadCipher.KeySizeBytes);
      var vmkTag = reader.ReadBytes(AeadCipher.TagSizeBytes);
      var payloadNonce = reader.ReadBytes(AeadCipher.NonceSizeBytes);
      var payloadTag = reader.ReadBytes(AeadCipher.TagSizeBytes);
      var ciphertextLength = reader.ReadBigEndian<int>();

      if (ciphertextLength < 8 || reader.BytesRemaining != ciphertextLength)
      {
         return new(SecretError.CorruptedData("Vault file ciphertext length mismatch."));
      }

      if (sealMode == SealModePassphrase && (iterations < MinPassphraseIterations || iterations > MaxPassphraseIterations))
      {
         return new(SecretError.CorruptedData("Vault file passphrase iteration count is out of allowed bounds."));
      }

      var requiredGeneration = Math.Max(_generation, _options.MinimumExpectedGeneration);

      if (fileGeneration < requiredGeneration)
      {
         SecretMetrics.RecordAuthFailure("vault_rollback");
         EmitAudit(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.RollbackDetected);
         return new(SecretError.Create(
            SecretErrorCode.RollbackDetected,
            $"Vault file generation {fileGeneration.ToString(CultureInfo.InvariantCulture)} is older than minimum expected generation {requiredGeneration.ToString(CultureInfo.InvariantCulture)}."));
      }

      if (sealMode != expectedMode)
      {
         RecordFailedUnsealLocked();
         SecretMetrics.RecordAuthFailure("vault_seal_mode");
         EmitAudit(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.InvalidUnsealKey);
         return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Vault file was sealed using a different credential mode."));
      }

      var candidateKek = PinnedSecretBuffer.Allocate(AeadCipher.KeySizeBytes, attemptOsLock: true);
      var candidateVmk = PinnedSecretBuffer.Allocate(AeadCipher.KeySizeBytes, attemptOsLock: true);
      var committed = false;

      try
      {
         if (expectedMode == SealModePassphrase)
         {
            KeyDerivation.DeriveKeyFromPassphrase(passphrase, salt, iterations, candidateKek.AsMutableSpan());
         }
         else
         {
            rawMasterKey.CopyTo(candidateKek.AsMutableSpan());
         }

         Span<byte> vmkAad = stackalloc byte[4 + 1 + 1 + 1 + 8 + 4 + SaltSizeBytes];
         WriteVmkAad(vmkAad, algorithm, sealMode, fileGeneration, iterations, salt);

         var unwrapResult = AeadCipher.Decrypt(algorithm, candidateKek.AsSpan(), vmkNonce, wrappedVmk, vmkTag, candidateVmk.AsMutableSpan(), vmkAad);

         if (unwrapResult.Failed)
         {
            RecordFailedUnsealLocked();
            SecretMetrics.RecordAuthFailure("vault_unseal");
            EmitAudit(SecretAuditAction.UnsealFailed, _options.FilePath, GetAuditGeneration(), succeeded: false, SecretErrorCode.InvalidUnsealKey);
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Invalid vault unseal credential or corrupted header."));
         }

         var ciphertext = fileBytes.Slice(HeaderSizeBytes, ciphertextLength);
         using var plaintextOwner = new SpanOwner<byte>(ciphertextLength, clearArray: true);

         try
         {
            var headerAad = fileBytes[..(HeaderSizeBytes - AeadCipher.TagSizeBytes - 4)];
            var decResult = AeadCipher.Decrypt(algorithm, candidateVmk.AsSpan(), payloadNonce, ciphertext, payloadTag, plaintextOwner.Span, headerAad);

            if (decResult.Failed)
            {
               SecretMetrics.RecordAuthFailure("vault_payload");
               EmitAudit(SecretAuditAction.UnsealFailed, _options.FilePath, GetAuditGeneration(), succeeded: false, SecretErrorCode.AuthenticationFailed);
               return decResult;
            }

            var payloadReader = new ByteReader(plaintextOwner.Span);
            var secretsLen = payloadReader.ReadBigEndian<int>();
            var keyRingLen = payloadReader.ReadBigEndian<int>();

            if (secretsLen < 0 || keyRingLen < 0 || (long)secretsLen + keyRingLen != payloadReader.BytesRemaining)
            {
               return new(SecretError.CorruptedData("Decrypted vault sections are malformed."));
            }

            var secretsSlice = payloadReader.ReadBytes(secretsLen);
            var keyRingSlice = payloadReader.ReadBytes(keyRingLen);

            var restoreSecrets = _secrets.RestoreBinarySnapshot(secretsSlice);

            if (restoreSecrets.Failed)
            {
               return restoreSecrets;
            }

            var restoreKeys = _keyRing.RestoreBinarySnapshot(keyRingSlice);

            if (restoreKeys.Failed)
            {
               _secrets.ClearAndZero();
               return restoreKeys;
            }

            ClearCredentialsLocked();
            _sealMode = sealMode;
            _generation = fileGeneration;
            _kdfIterations = iterations;
            _kdfSalt = salt.ToArray();
            _unsealKek = candidateKek;
            _vaultMasterKey = candidateVmk;
            _failedUnsealAttempts = 0;
            _lockedOutUntil = null;
            _isUnsealed = true;
            committed = true;

            EmitAudit(SecretAuditAction.VaultUnsealed, _options.FilePath, GetAuditGeneration(), succeeded: true);
            return new();
         }
         finally
         {
            CryptographicOperations.ZeroMemory(plaintextOwner.Span);
         }
      }
      finally
      {
         if (!committed)
         {
            candidateKek.Dispose();
            candidateVmk.Dispose();
         }
      }
   }

   private VoidResult<SecretError> PersistAtomicLocked()
   {
      if (!_isUnsealed || _unsealKek is null || _vaultMasterKey is null || _kdfSalt is null)
      {
         return new(SecretError.VaultSealed());
      }

      var nextGeneration = _generation + 1;

      using var secretsSnapshot = _secrets.ExportBinarySnapshot();
      using var keyRingSnapshot = _keyRing.ExportBinarySnapshot();

      var combinedLength = 8 + secretsSnapshot.Length + keyRingSnapshot.Length;
      using var plaintextOwner = new SpanOwner<byte>(combinedLength, clearArray: true);

      try
      {
         using var payloadWriter = new ByteWriter(plaintextOwner.Span);
         payloadWriter.WriteBigEndian(secretsSnapshot.Length);
         payloadWriter.WriteBigEndian(keyRingSnapshot.Length);
         payloadWriter.WriteBytes(secretsSnapshot.AsSpan());
         payloadWriter.WriteBytes(keyRingSnapshot.AsSpan());

         Span<byte> vmkNonce = stackalloc byte[AeadCipher.NonceSizeBytes];
         Span<byte> wrappedVmk = stackalloc byte[AeadCipher.KeySizeBytes];
         Span<byte> vmkTag = stackalloc byte[AeadCipher.TagSizeBytes];
         Span<byte> payloadNonce = stackalloc byte[AeadCipher.NonceSizeBytes];
         Span<byte> payloadTag = stackalloc byte[AeadCipher.TagSizeBytes];

         RandomNumberGenerator.Fill(vmkNonce);
         RandomNumberGenerator.Fill(payloadNonce);

         Span<byte> vmkAad = stackalloc byte[4 + 1 + 1 + 1 + 8 + 4 + SaltSizeBytes];
         WriteVmkAad(vmkAad, _options.Algorithm, _sealMode, nextGeneration, _kdfIterations, _kdfSalt);

         var wrapResult = AeadCipher.Encrypt(_options.Algorithm, _unsealKek.AsSpan(), vmkNonce, _vaultMasterKey.AsSpan(), wrappedVmk, vmkTag, vmkAad);

         if (wrapResult.Failed)
         {
            return wrapResult;
         }

         var totalFileLength = HeaderSizeBytes + combinedLength;
         using var fileOwner = new SpanOwner<byte>(totalFileLength, clearArray: false);

         WriteVaultHeaderPrefix(
            fileOwner.Span[..HeaderSizeBytes],
            _options.Algorithm,
            _sealMode,
            nextGeneration,
            _kdfIterations,
            _kdfSalt,
            vmkNonce,
            wrappedVmk,
            vmkTag,
            payloadNonce);

         var headerAad = fileOwner.Span[..(HeaderSizeBytes - AeadCipher.TagSizeBytes - 4)];
         var ciphertextSlice = fileOwner.Span.Slice(HeaderSizeBytes, combinedLength);
         var encResult = AeadCipher.Encrypt(_options.Algorithm, _vaultMasterKey.AsSpan(), payloadNonce, plaintextOwner.Span, ciphertextSlice, payloadTag, headerAad);

         if (encResult.Failed)
         {
            return encResult;
         }

         var tagOffset = HeaderSizeBytes - AeadCipher.TagSizeBytes - 4;
         payloadTag.CopyTo(fileOwner.Span.Slice(tagOffset, AeadCipher.TagSizeBytes));
         BinaryPrimitives.WriteInt32BigEndian(fileOwner.Span.Slice(tagOffset + AeadCipher.TagSizeBytes, 4), combinedLength);

         var tempPath = $"{_options.FilePath}.{Guid.NewGuid():N}.tmp";

         try
         {
            var directory = Path.GetDirectoryName(Path.GetFullPath(_options.FilePath));

            if (!string.IsNullOrEmpty(directory))
            {
               Directory.CreateDirectory(directory);
            }

            using (var fs = CreateHardenedTempFileStream(tempPath))
            {
               fs.Write(fileOwner.Span);
               fs.Flush(flushToDisk: true);
            }

            FileHardening.ApplyOwnerOnlyPermissions(tempPath);

            if (_options.MaintainBackupFile && File.Exists(_options.FilePath))
            {
               File.Replace(tempPath, _options.FilePath, BackupFilePath, ignoreMetadataErrors: true);
            }
            else
            {
               File.Move(tempPath, _options.FilePath, overwrite: true);
            }

            FileHardening.TryFlushParentDirectory(_options.FilePath);
            _generation = nextGeneration;
         }
         catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
         {
            EmitAudit(SecretAuditAction.AccessDenied, _options.FilePath, 0, succeeded: false, SecretErrorCode.StorageFailure);
            return new(SecretError.StorageFailure($"Failed to persist sealed vault file: {ex.Message}"));
         }
         finally
         {
            try
            {
               if (File.Exists(tempPath))
               {
                  File.Delete(tempPath);
               }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
         }

         return new();
      }
      finally
      {
         CryptographicOperations.ZeroMemory(plaintextOwner.Span);
      }
   }

   private static FileStream CreateHardenedTempFileStream(string tempPath)
   {
      var streamOptions = new FileStreamOptions
      {
         Mode = FileMode.CreateNew,
         Access = FileAccess.Write,
         Share = FileShare.None,
         BufferSize = 4096,
         Options = FileOptions.WriteThrough
      };

      if (!OperatingSystem.IsWindows())
      {
         streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
      }

      return new FileStream(tempPath, streamOptions);
   }

   private VoidResult<SecretError> CheckLockoutLocked()
   {
      if (!_lockedOutUntil.HasValue)
      {
         return new();
      }

      var now = _options.TimeProvider.GetUtcNow();

      if (now < _lockedOutUntil.Value)
      {
         EmitAudit(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.VaultLockedOut);
         return new(SecretError.Create(SecretErrorCode.VaultLockedOut, "Vault unsealing is temporarily locked out after repeated failures."));
      }

      _lockedOutUntil = null;
      _failedUnsealAttempts = 0;
      return new();
   }

   private void RecordFailedUnsealLocked()
   {
      if (_options.MaxFailedUnsealAttempts <= 0)
      {
         return;
      }

      _failedUnsealAttempts++;

      if (_failedUnsealAttempts >= _options.MaxFailedUnsealAttempts)
      {
         _lockedOutUntil = _options.TimeProvider.GetUtcNow().Add(_options.UnsealLockoutDuration);
      }
   }

   private void ClearStagedShamirSharesLocked()
   {
      for (var i = 0; i < _stagedShamirShares.Count; i++)
      {
         _stagedShamirShares[i].Dispose();
      }

      _stagedShamirShares.Clear();
   }

   private void ClearSensitiveStateLocked()
   {
      _isUnsealed = false;
      _secrets.ClearAndZero();
      _keyRing.ClearAndZero();
      ClearCredentialsLocked();
   }

   private void ClearSensitiveStateLocked(out List<SecretChangeEvent>? removedEvents)
   {
      _isUnsealed = false;
      _secrets.ClearAndZeroDeferred(out removedEvents);
      _keyRing.ClearAndZero();
      ClearCredentialsLocked();
   }

   private void ClearCredentialsLocked()
   {
      _unsealKek?.Dispose();
      _unsealKek = null;

      _vaultMasterKey?.Dispose();
      _vaultMasterKey = null;

      if (_kdfSalt is not null)
      {
         CryptographicOperations.ZeroMemory(_kdfSalt);
         _kdfSalt = null;
      }
   }

   private ulong ResolveInitialGenerationBase()
      => _options.MinimumExpectedGeneration > 1 ? _options.MinimumExpectedGeneration - 1 : 0;

   private uint GetAuditGeneration()
      => (uint)Math.Min(_generation, uint.MaxValue);

   private void EmitAudit(
      SecretAuditAction action,
      string target,
      uint version,
      bool succeeded,
      SecretErrorCode errorCode = SecretErrorCode.None)
   {
      var auditEvent = new SecretAuditEvent(
         _options.TimeProvider.GetUtcNow(),
         action,
         target,
         version,
         succeeded,
         errorCode);

      _options.AuditSink.Record(in auditEvent);
   }

   private void ThrowIfDisposed()
   {
      if (_disposed)
      {
         throw new ObjectDisposedException(nameof(SealedFileVault));
      }
   }

   private static void WriteVaultHeaderPrefix(
      Span<byte> destination,
      CipherAlgorithm algorithm,
      byte sealMode,
      ulong generation,
      int iterations,
      ReadOnlySpan<byte> salt,
      ReadOnlySpan<byte> vmkNonce,
      ReadOnlySpan<byte> wrappedVmk,
      ReadOnlySpan<byte> vmkTag,
      ReadOnlySpan<byte> payloadNonce)
   {
      using var writer = new ByteWriter(destination);
      writer.WriteBigEndian(VaultMagic);
      writer.WriteByte(VaultFormatVersion);
      writer.WriteByte((byte)algorithm);
      writer.WriteByte(sealMode);
      writer.WriteBigEndian(generation);
      writer.WriteBigEndian(iterations);
      writer.WriteBytes(salt);
      writer.WriteBytes(vmkNonce);
      writer.WriteBytes(wrappedVmk);
      writer.WriteBytes(vmkTag);
      writer.WriteBytes(payloadNonce);
   }

   private static void WriteVmkAad(
      Span<byte> destination,
      CipherAlgorithm algorithm,
      byte sealMode,
      ulong generation,
      int iterations,
      ReadOnlySpan<byte> salt)
   {
      BinaryPrimitives.WriteUInt32BigEndian(destination[0..4], VaultMagic);
      destination[4] = VaultFormatVersion;
      destination[5] = (byte)algorithm;
      destination[6] = sealMode;
      BinaryPrimitives.WriteUInt64BigEndian(destination[7..15], generation);
      BinaryPrimitives.WriteInt32BigEndian(destination[15..19], iterations);
      salt.CopyTo(destination[19..]);
   }
}
