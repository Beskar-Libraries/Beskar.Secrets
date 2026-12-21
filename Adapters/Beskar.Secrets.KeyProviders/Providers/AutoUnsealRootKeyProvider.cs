using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;

namespace Beskar.Secrets.KeyProviders.Providers;

/// <summary>
/// HashiCorp-Vault-style auto-unseal <see cref="IRootKeyProvider"/> backed by any <see cref="IKeyWrappingProvider"/>.
/// Defaults to fail-closed (<c>createIfMissing = false</c>) so cluster worker nodes never accidentally mint divergent
/// local root keys. For single-node or initial bootstrap, use <see cref="OpenOrCreateSingleNode"/>, which serializes
/// concurrent first boots via an exclusive lock file and non-overwriting atomic commit so two processes starting
/// simultaneously can never overwrite each other's freshly generated root key.
/// </summary>
public sealed class AutoUnsealRootKeyProvider : IRootKeyProvider
{
   private const int MaxLockWaitAttempts = 100;

   private readonly string _wrappedKeyFilePath;
   private readonly IKeyWrappingProvider _wrappingProvider;
   private readonly bool _createIfMissing;
   private readonly TimeProvider _timeProvider;

   /// <summary>Initializes a new <see cref="AutoUnsealRootKeyProvider"/>.</summary>
   /// <param name="wrappedKeyFilePath">Path to the opaque KMS or DPAPI-wrapped root key blob.</param>
   /// <param name="wrappingProvider">External KMS, HSM, DPAPI, or passphrase key wrapper.</param>
   /// <param name="createIfMissing">
   /// Defaults to <see langword="false"/> (safe for multi-node clusters). Pass <see langword="true"/> or use
   /// <see cref="OpenOrCreateSingleNode"/> only for single-node deployments or one-time cluster bootstrap.
   /// </param>
   /// <param name="timeProvider">Optional <see cref="TimeProvider"/> used for exclusive lock backoff delays.</param>
   public AutoUnsealRootKeyProvider(
      string wrappedKeyFilePath,
      IKeyWrappingProvider wrappingProvider,
      bool createIfMissing = false,
      TimeProvider? timeProvider = null)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(wrappedKeyFilePath);
      ArgumentNullException.ThrowIfNull(wrappingProvider);

      _wrappedKeyFilePath = wrappedKeyFilePath;
      _wrappingProvider = wrappingProvider;
      _createIfMissing = createIfMissing;
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <summary>
   /// Creates a cluster-safe <see cref="AutoUnsealRootKeyProvider"/> that requires a pre-provisioned wrapped key blob
   /// and fails closed with <see cref="SecretErrorCode.NotFound"/> if the blob is missing.
   /// </summary>
   public static AutoUnsealRootKeyProvider OpenExisting(
      string wrappedKeyFilePath,
      IKeyWrappingProvider wrappingProvider)
      => new(wrappedKeyFilePath, wrappingProvider, createIfMissing: false);

   /// <summary>
   /// Creates a single-node or bootstrap <see cref="AutoUnsealRootKeyProvider"/> that atomically generates and wraps
   /// a fresh 256-bit root key on first boot if the blob does not yet exist, without ever overwriting an existing blob.
   /// </summary>
   public static AutoUnsealRootKeyProvider OpenOrCreateSingleNode(
      string wrappedKeyFilePath,
      IKeyWrappingProvider wrappingProvider,
      TimeProvider? timeProvider = null)
      => new(wrappedKeyFilePath, wrappingProvider, createIfMissing: true, timeProvider);

   /// <inheritdoc />
   public async ValueTask<Result<SecretLease, SecretError>> LoadRootKeyAsync(CancellationToken ct = default)
   {
      if (File.Exists(_wrappedKeyFilePath))
      {
         return await ReadAndUnwrapAsync(ct).ConfigureAwait(false);
      }

      if (!_createIfMissing)
      {
         return new(SecretError.NotFound(_wrappedKeyFilePath));
      }

      var directory = Path.GetDirectoryName(Path.GetFullPath(_wrappedKeyFilePath));

      if (!string.IsNullOrEmpty(directory))
      {
         Directory.CreateDirectory(directory);
      }

      var lockPath = $"{_wrappedKeyFilePath}.init.lock";
      await using var initLock = await AcquireExclusiveInitLockAsync(lockPath, ct).ConfigureAwait(false);

      try
      {
         if (File.Exists(_wrappedKeyFilePath))
         {
            return await ReadAndUnwrapAsync(ct).ConfigureAwait(false);
         }

         var freshKey = SecretLease.CreateRandom(AeadCipher.KeySizeBytes);

         try
         {
            var wrapResult = await _wrappingProvider.WrapKeyAsync(freshKey.AsMemory(), ct).ConfigureAwait(false);

            if (wrapResult.Failed)
            {
               freshKey.Dispose();
               return new(wrapResult.Error);
            }

            if (TryWriteCreateNewAtomic(_wrappedKeyFilePath, wrapResult.Success!))
            {
               return new(freshKey);
            }

            freshKey.Dispose();
            return await ReadAndUnwrapAsync(ct).ConfigureAwait(false);
         }
         catch
         {
            freshKey.Dispose();
            throw;
         }
      }
      finally
      {
         await initLock.DisposeAsync().ConfigureAwait(false);
         TryDeleteQuietly(lockPath);
      }
   }

   private async ValueTask<Result<SecretLease, SecretError>> ReadAndUnwrapAsync(CancellationToken ct)
   {
      var wrappedBytes = await File.ReadAllBytesAsync(_wrappedKeyFilePath, ct).ConfigureAwait(false);
      var unwrapResult = await _wrappingProvider.UnwrapKeyAsync(wrappedBytes, ct).ConfigureAwait(false);

      if (unwrapResult.Failed)
      {
         return unwrapResult;
      }

      if (unwrapResult.Success!.Length != AeadCipher.KeySizeBytes)
      {
         unwrapResult.Success.Dispose();
         return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Unwrapped root key was not 32 bytes."));
      }

      return unwrapResult;
   }

   private async ValueTask<FileStream> AcquireExclusiveInitLockAsync(string lockPath, CancellationToken ct)
   {
      for (var attempt = 0; attempt < MaxLockWaitAttempts; attempt++)
      {
         ct.ThrowIfCancellationRequested();

         try
         {
            var lockOptions = new FileStreamOptions
            {
               Mode = FileMode.OpenOrCreate,
               Access = FileAccess.ReadWrite,
               Share = FileShare.None,
               BufferSize = 1,
               Options = FileOptions.None
            };

            if (!OperatingSystem.IsWindows())
            {
               lockOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            return new FileStream(lockPath, lockOptions);
         }
         catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && attempt + 1 < MaxLockWaitAttempts)
         {
            await Task.Delay(TimeSpan.FromMilliseconds(25), _timeProvider, ct).ConfigureAwait(false);
         }
      }

      throw new IOException($"Timed out waiting for exclusive root-key bootstrap lock at '{lockPath}'.");
   }

   private static bool TryWriteCreateNewAtomic(string targetPath, byte[] data)
   {
      var tempPath = $"{targetPath}.{Guid.NewGuid():N}.tmp";

      try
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

         using (var fs = new FileStream(tempPath, streamOptions))
         {
            fs.Write(data);
            fs.Flush(flushToDisk: true);
         }

         try
         {
            File.Move(tempPath, targetPath, overwrite: false);
            return true;
         }
         catch (IOException) when (File.Exists(targetPath))
         {
            return false;
         }
      }
      finally
      {
         TryDeleteQuietly(tempPath);
      }
   }

   private static void TryDeleteQuietly(string path)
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
      }
   }
}
