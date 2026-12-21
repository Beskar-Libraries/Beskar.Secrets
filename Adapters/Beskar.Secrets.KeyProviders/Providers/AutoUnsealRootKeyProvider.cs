using System.Runtime.InteropServices;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Vault;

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
   private const int MaxLockWaitAttempts = 400;
   private const int MaxWrappedKeyFileBytes = 64 * 1024;
   private const int PosixEexist = 17;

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

      try
      {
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

               if (wrapResult.Success is null || wrapResult.Success.Length == 0)
               {
                  freshKey.Dispose();
                  return new(SecretError.CorruptedData("Key wrapping provider returned an empty wrapped key blob."));
               }

               if (TryWriteCreateNewAtomic(_wrappedKeyFilePath, wrapResult.Success))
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
            if (!OperatingSystem.IsWindows())
            {
               if (File.Exists(_wrappedKeyFilePath))
               {
                  TryDeleteQuietly(lockPath);
               }

               await initLock.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
               await initLock.DisposeAsync().ConfigureAwait(false);
               TryDeleteQuietly(lockPath);
            }
         }
      }
      catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
      {
         return new(SecretError.StorageFailure($"Failed to initialize or read auto-unseal root key: {ex.Message}"));
      }
   }

   private async ValueTask<Result<SecretLease, SecretError>> ReadAndUnwrapAsync(CancellationToken ct)
   {
      byte[] wrappedBytes;

      try
      {
         await using var stream = new FileStream(
            _wrappedKeyFilePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 4096,
            useAsync: true);

         if (stream.CanSeek && stream.Length > MaxWrappedKeyFileBytes)
         {
            return new(SecretError.CorruptedData("Wrapped root key blob exceeds maximum supported size."));
         }

         var buffer = new byte[MaxWrappedKeyFileBytes + 1];
         var totalRead = 0;

         while (totalRead < buffer.Length)
         {
            var read = await stream.ReadAsync(buffer.AsMemory(totalRead), ct).ConfigureAwait(false);

            if (read == 0)
            {
               break;
            }

            totalRead += read;
         }

         if (totalRead == 0)
         {
            return new(SecretError.CorruptedData("Wrapped root key blob file is empty."));
         }

         if (totalRead > MaxWrappedKeyFileBytes)
         {
            return new(SecretError.CorruptedData("Wrapped root key blob exceeds maximum supported size."));
         }

         wrappedBytes = buffer.AsSpan(0, totalRead).ToArray();
      }
      catch (FileNotFoundException)
      {
         return new(SecretError.NotFound(_wrappedKeyFilePath));
      }
      catch (DirectoryNotFoundException)
      {
         return new(SecretError.NotFound(_wrappedKeyFilePath));
      }
      catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
      {
         return new(SecretError.StorageFailure($"Failed to read wrapped root key blob: {ex.Message}"));
      }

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

         FileHardening.ApplyOwnerOnlyPermissions(tempPath);

         try
         {
            if (!OperatingSystem.IsWindows())
            {
               if (TryPosixHardLinkCreateNew(tempPath, targetPath, out var linked))
               {
                  if (linked)
                  {
                     FileHardening.TryFlushParentDirectory(targetPath);
                  }

                  return linked;
               }
            }

            File.Move(tempPath, targetPath, overwrite: false);
            FileHardening.TryFlushParentDirectory(targetPath);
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

   private static bool TryPosixHardLinkCreateNew(string sourcePath, string targetPath, out bool created)
   {
      try
      {
         if (PosixLink(sourcePath, targetPath) == 0)
         {
            created = true;
            return true;
         }

         var errno = Marshal.GetLastPInvokeError();

         if (errno == PosixEexist || File.Exists(targetPath))
         {
            created = false;
            return true;
         }

         created = false;
         return false;
      }
      catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
      {
         created = false;
         return false;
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
         // ignored
      }
   }

   [DllImport("libc", EntryPoint = "link", SetLastError = true)]
   private static extern int PosixLink(
      [MarshalAs(UnmanagedType.LPUTF8Str)] string oldPath,
      [MarshalAs(UnmanagedType.LPUTF8Str)] string newPath);
}
