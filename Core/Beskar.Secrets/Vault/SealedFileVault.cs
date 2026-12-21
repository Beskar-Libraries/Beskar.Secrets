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
   private readonly int _maxAcceptedPassphraseIterations;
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
      ArgumentNullException.ThrowIfNull(options.TimeProvider, nameof(options));
      ArgumentNullException.ThrowIfNull(options.AuditSink, nameof(options));

      if (!options.Algorithm.IsFastDefined())
      {
         throw new ArgumentOutOfRangeException(nameof(options), "Unsupported vault cipher algorithm.");
      }

      ArgumentOutOfRangeException.ThrowIfLessThan(options.PassphraseIterations, MinPassphraseIterations);
      ArgumentOutOfRangeException.ThrowIfGreaterThan(options.PassphraseIterations, MaxPassphraseIterations);
      ArgumentOutOfRangeException.ThrowIfLessThan(options.MaxAcceptedPassphraseIterations, MinPassphraseIterations);
      ArgumentOutOfRangeException.ThrowIfGreaterThan(options.MaxAcceptedPassphraseIterations, MaxPassphraseIterations);
      ArgumentOutOfRangeException.ThrowIfNegative(options.MaxFailedUnsealAttempts);

      if (options.MaxFailedUnsealAttempts > 0 && options.UnsealLockoutDuration <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "UnsealLockoutDuration must be positive when MaxFailedUnsealAttempts is enabled.");
      }

      _options = options;
      _maxAcceptedPassphraseIterations = Math.Max(options.MaxAcceptedPassphraseIterations, options.PassphraseIterations);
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

      VoidResult<SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!overwriteExisting && File.Exists(_options.FilePath))
         {
            SecretMetrics.RecordGuardedOperation("vault_overwrite_blocked");
            pendingAudit = CreateAuditEvent(SecretAuditAction.OperationGuarded, _options.FilePath, 0, succeeded: false, SecretErrorCode.OperationGuarded);
            result = new(SecretError.OperationGuarded(
               $"Vault file '{_options.FilePath}' already exists. Unseal the existing vault instead of re-initializing, or pass overwriteExisting: true explicitly."));
         }
         else
         {
            var previousGeneration = _generation;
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

            var persistResult = PersistAtomicLocked(out var persistAudit);

            if (persistResult.Failed)
            {
               ClearSensitiveStateLocked();
               _generation = previousGeneration;
               pendingAudit = persistAudit;
               result = persistResult;
            }
            else
            {
               pendingAudit = CreateAuditEvent(SecretAuditAction.VaultUnsealed, _options.FilePath, GetAuditGeneration(), succeeded: true);
               result = new();
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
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

      VoidResult<SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!overwriteExisting && File.Exists(_options.FilePath))
         {
            SecretMetrics.RecordGuardedOperation("vault_overwrite_blocked");
            pendingAudit = CreateAuditEvent(SecretAuditAction.OperationGuarded, _options.FilePath, 0, succeeded: false, SecretErrorCode.OperationGuarded);
            result = new(SecretError.OperationGuarded(
               $"Vault file '{_options.FilePath}' already exists. Unseal the existing vault instead of re-initializing, or pass overwriteExisting: true explicitly."));
         }
         else
         {
            var previousGeneration = _generation;
            ClearSensitiveStateLocked();

            _sealMode = SealModeMasterKey;
            _generation = ResolveInitialGenerationBase();
            _kdfIterations = 0;
            _kdfSalt = new byte[SaltSizeBytes];
            _unsealKek = PinnedSecretBuffer.CopyFrom(masterKey, attemptOsLock: true);
            _vaultMasterKey = PinnedSecretBuffer.CreateRandom(AeadCipher.KeySizeBytes, attemptOsLock: true);
            _isUnsealed = true;

            var persistResult = PersistAtomicLocked(out var persistAudit);

            if (persistResult.Failed)
            {
               ClearSensitiveStateLocked();
               _generation = previousGeneration;
               pendingAudit = persistAudit;
               result = persistResult;
            }
            else
            {
               pendingAudit = CreateAuditEvent(SecretAuditAction.VaultUnsealed, _options.FilePath, GetAuditGeneration(), succeeded: true);
               result = new();
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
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

         Result<SecretLease[], SecretError> result;
         SecretAuditEvent? pendingAudit = null;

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
               pendingAudit = CreateAuditEvent(SecretAuditAction.OperationGuarded, _options.FilePath, 0, succeeded: false, SecretErrorCode.OperationGuarded);
               result = new(SecretError.OperationGuarded(
                  $"Vault file '{_options.FilePath}' already exists. Unseal the existing vault instead of re-initializing, or pass overwriteExisting: true explicitly."));
            }
            else
            {
               var previousGeneration = _generation;
               ClearSensitiveStateLocked();

               _sealMode = SealModeShamir;
               _generation = ResolveInitialGenerationBase();
               _kdfIterations = 0;
               _kdfSalt = new byte[SaltSizeBytes];
               _unsealKek = PinnedSecretBuffer.CopyFrom(rootKey, attemptOsLock: true);
               _vaultMasterKey = PinnedSecretBuffer.CreateRandom(AeadCipher.KeySizeBytes, attemptOsLock: true);
               _isUnsealed = true;

               var persistResult = PersistAtomicLocked(out var persistAudit);

               if (persistResult.Failed)
               {
                  ClearSensitiveStateLocked();
                  _generation = previousGeneration;

                  foreach (var share in splitResult.Success!)
                  {
                     share.Dispose();
                  }

                  pendingAudit = persistAudit;
                  result = new(persistResult.Error);
               }
               else
               {
                  pendingAudit = CreateAuditEvent(SecretAuditAction.VaultUnsealed, _options.FilePath, GetAuditGeneration(), succeeded: true);
                  result = splitResult;
               }
            }
         }

         RecordAuditIfPresent(pendingAudit);
         return result;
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

      Result<UnsealProgress, SecretError> result;
      SecretAuditEvent? pendingAudit = null;
      var unsealedNow = false;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_isUnsealed)
         {
            return new(new UnsealProgress(0, 0, IsUnsealed: true));
         }

         var lockoutError = CheckLockoutLocked(out pendingAudit);

         if (lockoutError.Failed)
         {
            result = new(lockoutError.Error);
         }
         else
         {
            var inspect = ShamirSecretSharing.InspectShare(share.AsSpan());

            if (inspect.Failed)
            {
               RecordFailedUnsealLocked();
               pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, inspect.Error.Code);
               result = new(inspect.Error);
            }
            else
            {
               var info = inspect.Success;

               if (info.SecretLength != AeadCipher.KeySizeBytes)
               {
                  RecordFailedUnsealLocked();
                  pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.InvalidUnsealKey);
                  result = new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Shamir unseal share secret length must be 32 bytes."));
               }
               else if (_stagedShamirShares.Count > 0 && !ShamirSecretSharing.HaveMatchingCommitment(share.AsSpan(), _stagedShamirShares[0].AsSpan()))
               {
                  RecordFailedUnsealLocked();
                  pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.InvalidUnsealKey);
                  result = new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Submitted Shamir share does not match the staged share set commitment or parameters."));
               }
               else
               {
                  var duplicate = false;

                  for (var i = 0; i < _stagedShamirShares.Count; i++)
                  {
                     var existing = ShamirSecretSharing.InspectShare(_stagedShamirShares[i].AsSpan()).Success;

                     if (existing.Index == info.Index)
                     {
                        duplicate = true;
                        break;
                     }
                  }

                  if (duplicate)
                  {
                     result = new(SecretError.InvalidArgument($"Shamir share index {info.Index.ToString(CultureInfo.InvariantCulture)} has already been submitted."));
                  }
                  else
                  {
                     _stagedShamirShares.Add(SecretLease.CopyFrom(share.AsSpan()));

                     if (_stagedShamirShares.Count < info.Threshold)
                     {
                        result = new(new UnsealProgress(_stagedShamirShares.Count, info.Threshold, IsUnsealed: false));
                     }
                     else
                     {
                        try
                        {
                           var combineResult = ShamirSecretSharing.Combine(_stagedShamirShares);

                           if (combineResult.Failed)
                           {
                              RecordFailedUnsealLocked();
                              pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, combineResult.Error.Code);
                              result = new(combineResult.Error);
                           }
                           else
                           {
                              using var reconstructedKey = combineResult.Success!;
                              var readResult = ReadVaultFileBytesLocked();

                              if (readResult.Failed)
                              {
                                 result = new(readResult.Error);
                              }
                              else
                              {
                                 var candidateKek = PinnedSecretBuffer.CopyFrom(reconstructedKey.AsSpan(), attemptOsLock: true);
                                 var unsealResult = UnsealFromBytesWithKekLocked(readResult.Success!, candidateKek, expectedMode: SealModeShamir, out pendingAudit);

                                 if (unsealResult.Failed)
                                 {
                                    result = new(unsealResult.Error);
                                 }
                                 else
                                 {
                                    unsealedNow = true;
                                    result = new(new UnsealProgress(info.Threshold, info.Threshold, IsUnsealed: true));
                                 }
                              }
                           }
                        }
                        finally
                        {
                           ClearStagedShamirSharesLocked();
                        }
                     }
                  }
               }
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);

      if (unsealedNow)
      {
         _secrets.NotifyActiveSecrets();
      }

      return result;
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

      var verifyAlreadyUnsealed = false;
      byte[]? fileBytes = null;
      byte[] saltCopy = [];
      var iterations = 0;
      VoidResult<SecretError>? earlyFailure = null;
      SecretAuditEvent? phase1Audit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_isUnsealed)
         {
            if (_sealMode != SealModePassphrase || _kdfSalt is null || _unsealKek is null)
            {
               phase1Audit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, GetAuditGeneration(), succeeded: false, SecretErrorCode.InvalidUnsealKey);
               earlyFailure = new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Vault is already unsealed with a different credential mode."));
            }
            else
            {
               verifyAlreadyUnsealed = true;
               saltCopy = _kdfSalt.ToArray();
               iterations = _kdfIterations;
            }
         }
         else
         {
            var lockoutError = CheckLockoutLocked(out phase1Audit);

            if (lockoutError.Failed)
            {
               earlyFailure = lockoutError;
            }
            else
            {
               var readResult = ReadVaultFileBytesLocked();

               if (readResult.Failed)
               {
                  earlyFailure = new(readResult.Error);
               }
               else
               {
                  fileBytes = readResult.Success!;
                  var preflight = ValidatePassphraseHeaderLocked(fileBytes, out saltCopy, out iterations, out phase1Audit);

                  if (preflight.Failed)
                  {
                     earlyFailure = preflight;
                  }
               }
            }
         }
      }

      if (earlyFailure.HasValue)
      {
         RecordAuditIfPresent(phase1Audit);
         return earlyFailure.Value;
      }

      var candidateKek = PinnedSecretBuffer.Allocate(AeadCipher.KeySizeBytes, attemptOsLock: true);

      try
      {
         KeyDerivation.DeriveKeyFromPassphrase(passphrase, saltCopy, iterations, candidateKek.AsMutableSpan());
      }
      catch
      {
         candidateKek.Dispose();
         throw;
      }

      VoidResult<SecretError> finalResult;
      SecretAuditEvent? finalAudit = null;
      var unsealedNow = false;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_isUnsealed)
         {
            var matches = _sealMode == SealModePassphrase
               && _unsealKek is not null
               && _kdfSalt is not null
               && _kdfIterations == iterations
               && _kdfSalt.AsSpan().SequenceEqual(saltCopy)
               && _unsealKek.FixedTimeEquals(candidateKek.AsSpan());

            candidateKek.Dispose();

            if (matches)
            {
               finalResult = new();
            }
            else
            {
               finalAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, GetAuditGeneration(), succeeded: false, SecretErrorCode.InvalidUnsealKey);
               finalResult = new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Invalid vault unseal passphrase."));
            }
         }
         else if (verifyAlreadyUnsealed || fileBytes is null)
         {
            candidateKek.Dispose();
            var readResult = ReadVaultFileBytesLocked();

            if (readResult.Failed)
            {
               finalResult = new(readResult.Error);
            }
            else
            {
               var revalidated = ValidatePassphraseHeaderLocked(readResult.Success!, out var currentSalt, out var currentIterations, out finalAudit);

               if (revalidated.Failed)
               {
                  finalResult = revalidated;
               }
               else
               {
                  var retryKek = PinnedSecretBuffer.Allocate(AeadCipher.KeySizeBytes, attemptOsLock: true);

                  try
                  {
                     KeyDerivation.DeriveKeyFromPassphrase(passphrase, currentSalt, currentIterations, retryKek.AsMutableSpan());
                  }
                  catch
                  {
                     retryKek.Dispose();
                     throw;
                  }

                  finalResult = UnsealFromBytesWithKekLocked(readResult.Success!, retryKek, expectedMode: SealModePassphrase, out finalAudit);
                  unsealedNow = finalResult.IsSuccess;
               }
            }
         }
         else
         {
            var lockoutError = CheckLockoutLocked(out finalAudit);

            if (lockoutError.Failed)
            {
               candidateKek.Dispose();
               finalResult = lockoutError;
            }
            else
            {
               finalResult = UnsealFromBytesWithKekLocked(fileBytes, candidateKek, expectedMode: SealModePassphrase, out finalAudit);
               unsealedNow = finalResult.IsSuccess;
            }
         }
      }

      RecordAuditIfPresent(finalAudit);

      if (unsealedNow)
      {
         _secrets.NotifyActiveSecrets();
      }

      return finalResult;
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
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_isUnsealed)
         {
            if (_sealMode == SealModeMasterKey && _unsealKek is not null && _unsealKek.FixedTimeEquals(masterKey))
            {
               return new();
            }

            pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, GetAuditGeneration(), succeeded: false, SecretErrorCode.InvalidUnsealKey);
            result = new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Invalid vault master key."));
         }
         else
         {
            var lockoutError = CheckLockoutLocked(out pendingAudit);

            if (lockoutError.Failed)
            {
               result = lockoutError;
            }
            else
            {
               var readResult = ReadVaultFileBytesLocked();

               if (readResult.Failed)
               {
                  return new(readResult.Error);
               }

               var candidateKek = PinnedSecretBuffer.CopyFrom(masterKey, attemptOsLock: true);
               result = UnsealFromBytesWithKekLocked(readResult.Success!, candidateKek, expectedMode: SealModeMasterKey, out pendingAudit);
               unsealedNow = result.IsSuccess;
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);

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

      VoidResult<SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed || _vaultMasterKey is null)
         {
            newUnsealKek.Dispose();
            return new(SecretError.VaultSealed());
         }

         var previousSealMode = _sealMode;
         var previousIterations = _kdfIterations;
         var previousSalt = _kdfSalt;
         var previousUnsealKek = _unsealKek;

         _sealMode = SealModePassphrase;
         _kdfIterations = _options.PassphraseIterations;
         _kdfSalt = newSalt;
         _unsealKek = newUnsealKek;

         var persistResult = PersistAtomicLocked(out var persistAudit);

         if (persistResult.Failed)
         {
            _sealMode = previousSealMode;
            _kdfIterations = previousIterations;
            _kdfSalt = previousSalt;
            _unsealKek = previousUnsealKek;
            newUnsealKek.Dispose();
            pendingAudit = persistAudit;
            result = persistResult;
         }
         else
         {
            previousUnsealKek?.Dispose();

            if (previousSalt is not null)
            {
               CryptographicOperations.ZeroMemory(previousSalt);
            }

            pendingAudit = CreateAuditEvent(SecretAuditAction.VaultMasterKeyRotated, _options.FilePath, GetAuditGeneration(), succeeded: true);
            result = new();
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <summary>Generates a fresh 256-bit internal Vault Master Key (VMK) and re-encrypts the entire vault file atomically.</summary>
   public VoidResult<SecretError> RotateVaultMasterKey()
   {
      VoidResult<SecretError> result;
      SecretAuditEvent? pendingAudit = null;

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

         var persistResult = PersistAtomicLocked(out var persistAudit);

         if (persistResult.Failed)
         {
            _vaultMasterKey = previousVmk;
            freshVmk.Dispose();
            pendingAudit = persistAudit;
            result = persistResult;
         }
         else
         {
            previousVmk.Dispose();
            pendingAudit = CreateAuditEvent(SecretAuditAction.VaultMasterKeyRotated, _options.FilePath, GetAuditGeneration(), succeeded: true);
            result = new();
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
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

      Result<SecretEntry, SecretError> result;
      SecretAuditEvent? pendingAudit;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, name, version ?? 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            result = _secrets.GetDeferredAudit(name, version, includeExpired: false, out pendingAudit);
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return ValueTask.FromResult(result);
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretEntry, SecretError>> GetHistoricalForDecryptionAsync(
      string name,
      uint version,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      Result<SecretEntry, SecretError> result;
      SecretAuditEvent? pendingAudit;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, name, version, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            result = _secrets.GetDeferredAudit(name, version, includeExpired: true, out pendingAudit);
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return ValueTask.FromResult(result);
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretMetadata, SecretError>> SetAsync(
      string name,
      ReadOnlyMemory<byte> value,
      SecretPutOptions options = default,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      Result<SecretMetadata, SecretError> result;
      SecretChangeEvent? pendingEvent = null;
      SecretAuditEvent? pendingAudit = null;
      var committed = false;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, name, 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            using var rollback = _secrets.ExportBinarySnapshot();
            result = _secrets.SetDeferred(name, value.Span, options, out pendingEvent, out pendingAudit);

            if (result.IsSuccess)
            {
               var persistResult = PersistAtomicLocked(out var persistAudit);

               if (persistResult.Failed)
               {
                  _secrets.RestoreBinarySnapshot(rollback.AsSpan());
                  pendingEvent = null;
                  pendingAudit = persistAudit;
                  result = new(persistResult.Error);
               }
               else
               {
                  committed = true;
               }
            }
         }
      }

      if (committed)
      {
         SecretMetrics.RecordVaultWrite(succeeded: true);
      }

      RecordAuditIfPresent(pendingAudit);

      if (pendingEvent.HasValue)
      {
         _secrets.NotifyDeferred(pendingEvent.Value);
      }

      return ValueTask.FromResult(result);
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> DeleteAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      VoidResult<SecretError> result;
      SecretChangeEvent? pendingEvent = null;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, name, 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            using var rollback = _secrets.ExportBinarySnapshot();
            result = _secrets.DeleteDeferred(name, out pendingEvent, out pendingAudit);

            if (result.IsSuccess)
            {
               var persistResult = PersistAtomicLocked(out var persistAudit);

               if (persistResult.Failed)
               {
                  _secrets.RestoreBinarySnapshot(rollback.AsSpan());
                  pendingEvent = null;
                  pendingAudit = persistAudit;
                  result = persistResult;
               }
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);

      if (pendingEvent.HasValue)
      {
         _secrets.NotifyDeferred(pendingEvent.Value);
      }

      return ValueTask.FromResult(result);
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> UndeleteAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      VoidResult<SecretError> result;
      SecretChangeEvent? pendingEvent = null;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, name, 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            using var rollback = _secrets.ExportBinarySnapshot();
            result = _secrets.UndeleteDeferred(name, out pendingEvent, out pendingAudit);

            if (result.IsSuccess)
            {
               var persistResult = PersistAtomicLocked(out var persistAudit);

               if (persistResult.Failed)
               {
                  _secrets.RestoreBinarySnapshot(rollback.AsSpan());
                  pendingEvent = null;
                  pendingAudit = persistAudit;
                  result = persistResult;
               }
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);

      if (pendingEvent.HasValue)
      {
         _secrets.NotifyDeferred(pendingEvent.Value);
      }

      return ValueTask.FromResult(result);
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> DestroyAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      VoidResult<SecretError> result;
      SecretChangeEvent? pendingEvent = null;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, name, version ?? 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            using var rollback = _secrets.ExportBinarySnapshot();
            result = _secrets.DestroyDeferred(name, version, out pendingEvent, out pendingAudit);

            if (result.IsSuccess)
            {
               var persistResult = PersistAtomicLocked(out var persistAudit);

               if (persistResult.Failed)
               {
                  _secrets.RestoreBinarySnapshot(rollback.AsSpan());
                  pendingEvent = null;
                  pendingAudit = persistAudit;
                  result = persistResult;
               }
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);

      if (pendingEvent.HasValue)
      {
         _secrets.NotifyDeferred(pendingEvent.Value);
      }

      return ValueTask.FromResult(result);
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretMetadata, SecretError>> GetMetadataAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      Result<SecretMetadata, SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, name, 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            result = _secrets.GetMetadata(name);
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return ValueTask.FromResult(result);
   }

   /// <inheritdoc />
   public ValueTask<Result<IReadOnlyList<SecretMetadata>, SecretError>> GetVersionsAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      Result<IReadOnlyList<SecretMetadata>, SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, name, 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            result = _secrets.GetVersions(name);
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return ValueTask.FromResult(result);
   }

   /// <inheritdoc />
   public ValueTask<Result<IReadOnlyList<string>, SecretError>> ListNamesAsync(
      string? prefix = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      Result<IReadOnlyList<string>, SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, prefix ?? "*", 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            result = new(_secrets.ListNames(prefix));
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return ValueTask.FromResult(result);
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
      Result<KeyVersionInfo, SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, keyName, 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            using var rollback = _keyRing.ExportBinarySnapshot();
            result = _keyRing.CreateKeyDeferred(keyName, algorithm, purpose, lifetime, out pendingAudit);

            if (result.IsSuccess)
            {
               var persist = PersistAtomicLocked(out var persistAudit);

               if (persist.Failed)
               {
                  _keyRing.RestoreBinarySnapshot(rollback.AsSpan());
                  pendingAudit = persistAudit;
                  result = new(persist.Error);
               }
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   internal Result<KeyVersionInfo, SecretError> RotateKeyInternal(
      string keyName,
      CipherAlgorithm? newAlgorithm,
      TimeSpan? lifetime)
   {
      Result<KeyVersionInfo, SecretError> result;
      SecretAuditEvent? pendingAudit = null;
      var committed = false;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, keyName, 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            using var rollback = _keyRing.ExportBinarySnapshot();
            result = _keyRing.RotateKeyDeferred(keyName, newAlgorithm, lifetime, deferSuccessSideEffects: true, out pendingAudit);

            if (result.IsSuccess)
            {
               var persist = PersistAtomicLocked(out var persistAudit);

               if (persist.Failed)
               {
                  _keyRing.RestoreBinarySnapshot(rollback.AsSpan());
                  pendingAudit = persistAudit;
                  result = new(persist.Error);
               }
               else
               {
                  committed = true;
               }
            }
         }
      }

      if (committed)
      {
         SecretMetrics.RecordKeyRotation(keyName);
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   internal VoidResult<SecretError> RevokeKeyInternal(string keyName, uint version, bool allowRevokeActive)
   {
      VoidResult<SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, keyName, version, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            using var rollback = _keyRing.ExportBinarySnapshot();
            result = _keyRing.RevokeKeyDeferred(keyName, version, allowRevokeActive, out pendingAudit);

            if (result.IsSuccess)
            {
               var persist = PersistAtomicLocked(out var persistAudit);

               if (persist.Failed)
               {
                  _keyRing.RestoreBinarySnapshot(rollback.AsSpan());
                  pendingAudit = persistAudit;
                  result = persist;
               }
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   internal Result<KeyVersionInfo, SecretError> ExportPrimaryKeyInternal(
      string keyName,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      Result<KeyVersionInfo, SecretError> result;
      SecretAuditEvent? pendingAudit;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, keyName, 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            result = _keyRing.ExportPrimaryKeyDeferredAudit(keyName, expectedPurpose, destination, out pendingAudit);
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   internal Result<KeyVersionInfo, SecretError> ExportKeyVersionInternal(
      ReadOnlySpan<char> keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      Result<KeyVersionInfo, SecretError> result;
      SecretAuditEvent? pendingAudit;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, keyName.ToString(), version, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            result = _keyRing.ExportKeyVersionDeferredAudit(keyName, version, expectedPurpose, destination, out pendingAudit);
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   internal Result<KeyVersionInfo, SecretError> GetPrimaryKeyInfoInternal(string keyName)
   {
      Result<KeyVersionInfo, SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_isUnsealed)
         {
            pendingAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, keyName, 0, succeeded: false, SecretErrorCode.VaultSealed);
            result = new(SecretError.VaultSealed());
         }
         else
         {
            result = _keyRing.GetPrimaryKeyInfo(keyName);
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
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

   private VoidResult<SecretError> ValidatePassphraseHeaderLocked(
      ReadOnlySpan<byte> fileBytes,
      out byte[] saltCopy,
      out int iterations,
      out SecretAuditEvent? pendingAudit)
   {
      saltCopy = [];
      iterations = 0;
      pendingAudit = null;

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
      var headerIterations = reader.ReadBigEndian<int>();
      var salt = reader.ReadBytes(SaltSizeBytes);
      _ = reader.ReadBytes(AeadCipher.NonceSizeBytes + AeadCipher.KeySizeBytes + AeadCipher.TagSizeBytes + AeadCipher.NonceSizeBytes + AeadCipher.TagSizeBytes);
      var ciphertextLength = reader.ReadBigEndian<int>();

      if (ciphertextLength < 8 || reader.BytesRemaining != ciphertextLength)
      {
         return new(SecretError.CorruptedData("Vault file ciphertext length mismatch."));
      }

      if (sealMode == SealModePassphrase && (headerIterations < MinPassphraseIterations || headerIterations > _maxAcceptedPassphraseIterations))
      {
         return new(SecretError.CorruptedData("Vault file passphrase iteration count is out of allowed bounds."));
      }

      var requiredGeneration = Math.Max(_generation, _options.MinimumExpectedGeneration);

      if (fileGeneration < requiredGeneration)
      {
         SecretMetrics.RecordAuthFailure("vault_rollback");
         pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.RollbackDetected);
         return new(SecretError.Create(
            SecretErrorCode.RollbackDetected,
            $"Vault file generation {fileGeneration.ToString(CultureInfo.InvariantCulture)} is older than minimum expected generation {requiredGeneration.ToString(CultureInfo.InvariantCulture)}."));
      }

      if (sealMode != SealModePassphrase)
      {
         RecordFailedUnsealLocked();
         SecretMetrics.RecordAuthFailure("vault_seal_mode");
         pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.InvalidUnsealKey);
         return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Vault file was sealed using a different credential mode."));
      }

      saltCopy = salt.ToArray();
      iterations = headerIterations;
      return new();
   }

   private VoidResult<SecretError> UnsealFromBytesWithKekLocked(
      ReadOnlySpan<byte> fileBytes,
      PinnedSecretBuffer candidateKek,
      byte expectedMode,
      out SecretAuditEvent? pendingAudit)
   {
      pendingAudit = null;
      var committed = false;
      PinnedSecretBuffer? candidateVmk = null;

      try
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

         if (sealMode == SealModePassphrase && (iterations < MinPassphraseIterations || iterations > _maxAcceptedPassphraseIterations))
         {
            return new(SecretError.CorruptedData("Vault file passphrase iteration count is out of allowed bounds."));
         }

         var requiredGeneration = Math.Max(_generation, _options.MinimumExpectedGeneration);

         if (fileGeneration < requiredGeneration)
         {
            SecretMetrics.RecordAuthFailure("vault_rollback");
            pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.RollbackDetected);
            return new(SecretError.Create(
               SecretErrorCode.RollbackDetected,
               $"Vault file generation {fileGeneration.ToString(CultureInfo.InvariantCulture)} is older than minimum expected generation {requiredGeneration.ToString(CultureInfo.InvariantCulture)}."));
         }

         if (sealMode != expectedMode)
         {
            RecordFailedUnsealLocked();
            SecretMetrics.RecordAuthFailure("vault_seal_mode");
            pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.InvalidUnsealKey);
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Vault file was sealed using a different credential mode."));
         }

         candidateVmk = PinnedSecretBuffer.Allocate(AeadCipher.KeySizeBytes, attemptOsLock: true);

         Span<byte> vmkAad = stackalloc byte[4 + 1 + 1 + 1 + 8 + 4 + SaltSizeBytes];
         WriteVmkAad(vmkAad, algorithm, sealMode, fileGeneration, iterations, salt);

         var unwrapResult = AeadCipher.Decrypt(algorithm, candidateKek.AsSpan(), vmkNonce, wrappedVmk, vmkTag, candidateVmk.AsMutableSpan(), vmkAad);

         if (unwrapResult.Failed)
         {
            RecordFailedUnsealLocked();
            SecretMetrics.RecordAuthFailure("vault_unseal");
            pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, GetAuditGeneration(), succeeded: false, SecretErrorCode.InvalidUnsealKey);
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
               pendingAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, GetAuditGeneration(), succeeded: false, SecretErrorCode.AuthenticationFailed);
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

            pendingAudit = CreateAuditEvent(SecretAuditAction.VaultUnsealed, _options.FilePath, GetAuditGeneration(), succeeded: true);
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
            candidateVmk?.Dispose();
         }
      }
   }

   private VoidResult<SecretError> PersistAtomicLocked(out SecretAuditEvent? failureAudit)
   {
      failureAudit = null;

      if (!_isUnsealed || _unsealKek is null || _vaultMasterKey is null || _kdfSalt is null)
      {
         return new(SecretError.VaultSealed());
      }

      if (_generation == ulong.MaxValue)
      {
         return new(SecretError.InvalidArgument("Vault file generation counter has reached its maximum representable value."));
      }

      var nextGeneration = checked(_generation + 1);

      using var secretsSnapshot = _secrets.ExportBinarySnapshot();
      using var keyRingSnapshot = _keyRing.ExportBinarySnapshot();

      var combinedLength = checked(8 + secretsSnapshot.Length + keyRingSnapshot.Length);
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

         var totalFileLength = checked(HeaderSizeBytes + combinedLength);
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
               if (OperatingSystem.IsWindows())
               {
                  File.Replace(tempPath, _options.FilePath, BackupFilePath, ignoreMetadataErrors: true);
                  FileHardening.ApplyOwnerOnlyPermissions(_options.FilePath);
                  FileHardening.ApplyOwnerOnlyPermissions(BackupFilePath);
               }
               else
               {
                  var backupTempPath = $"{BackupFilePath}.{Guid.NewGuid():N}.tmp";

                  try
                  {
                     using (var sourceStream = new FileStream(_options.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                     using (var backupStream = CreateHardenedTempFileStream(backupTempPath))
                     {
                        sourceStream.CopyTo(backupStream);
                        backupStream.Flush(flushToDisk: true);
                     }

                     FileHardening.ApplyOwnerOnlyPermissions(backupTempPath);
                     File.Move(backupTempPath, BackupFilePath, overwrite: true);
                  }
                  finally
                  {
                     TryDeleteFileBestEffort(backupTempPath);
                  }

                  File.Move(tempPath, _options.FilePath, overwrite: true);
               }
            }
            else
            {
               File.Move(tempPath, _options.FilePath, overwrite: true);

               if (OperatingSystem.IsWindows())
               {
                  FileHardening.ApplyOwnerOnlyPermissions(_options.FilePath);
               }
            }

            FileHardening.TryFlushParentDirectory(_options.FilePath);
            _generation = nextGeneration;
         }
         catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
         {
            failureAudit = CreateAuditEvent(SecretAuditAction.AccessDenied, _options.FilePath, 0, succeeded: false, SecretErrorCode.StorageFailure);
            return new(SecretError.StorageFailure($"Failed to persist sealed vault file: {ex.Message}"));
         }
         finally
         {
            TryDeleteFileBestEffort(tempPath);
         }

         return new();
      }
      finally
      {
         CryptographicOperations.ZeroMemory(plaintextOwner.Span);
      }
   }

   private static void TryDeleteFileBestEffort(string path)
   {
      try
      {
         if (File.Exists(path))
         {
            File.Delete(path);
         }
      }
      catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
      {
         // ignored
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

   private VoidResult<SecretError> CheckLockoutLocked(out SecretAuditEvent? lockoutAudit)
   {
      lockoutAudit = null;

      if (!_lockedOutUntil.HasValue)
      {
         return new();
      }

      var now = _options.TimeProvider.GetUtcNow();

      if (now < _lockedOutUntil.Value)
      {
         lockoutAudit = CreateAuditEvent(SecretAuditAction.UnsealFailed, _options.FilePath, 0, succeeded: false, SecretErrorCode.VaultLockedOut);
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

   private SecretAuditEvent CreateAuditEvent(
      SecretAuditAction action,
      string target,
      uint version,
      bool succeeded,
      SecretErrorCode errorCode = SecretErrorCode.None)
      => new(
         _options.TimeProvider.GetUtcNow(),
         action,
         target,
         version,
         succeeded,
         errorCode);

   private void RecordAuditIfPresent(SecretAuditEvent? auditEvent)
   {
      if (auditEvent.HasValue)
      {
         var evt = auditEvent.Value;
         _options.AuditSink.Record(in evt);
      }
   }

   private void EmitAudit(
      SecretAuditAction action,
      string target,
      uint version,
      bool succeeded,
      SecretErrorCode errorCode = SecretErrorCode.None)
   {
      var auditEvent = CreateAuditEvent(action, target, version, succeeded, errorCode);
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
