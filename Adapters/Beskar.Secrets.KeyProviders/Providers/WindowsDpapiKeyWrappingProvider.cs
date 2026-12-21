using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.KeyProviders.Enums;

namespace Beskar.Secrets.KeyProviders.Providers;

/// <summary>
/// Zero-dependency, NativeAOT-compatible Windows DPAPI <see cref="IKeyWrappingProvider"/> backed directly by
/// <c>crypt32.dll</c> (<c>CryptProtectData</c> / <c>CryptUnprotectData</c>) with optional application entropy
/// and deterministic zeroing of unmanaged buffers.
/// </summary>
public sealed unsafe class WindowsDpapiKeyWrappingProvider : IKeyWrappingProvider, IDisposable
{
   private const uint CryptProtectUiForbidden = 0x01;
   private const uint CryptProtectLocalMachine = 0x04;

   private readonly DpapiScope _scope;
   private readonly PinnedSecretBuffer? _entropy;
   private int _disposed;

   /// <summary>Initializes a new <see cref="WindowsDpapiKeyWrappingProvider"/>.</summary>
   /// <param name="scope">DPAPI user or machine protection scope.</param>
   /// <param name="optionalEntropy">Optional additional secret entropy bound into DPAPI wrap and unwrap operations.</param>
   public WindowsDpapiKeyWrappingProvider(
      DpapiScope scope = DpapiScope.CurrentUser,
      ReadOnlySpan<byte> optionalEntropy = default)
   {
      if (!scope.IsFastDefined())
      {
         throw new ArgumentOutOfRangeException(nameof(scope), "Unsupported DPAPI scope.");
      }

      _scope = scope;
      _entropy = optionalEntropy.IsEmpty ? null : PinnedSecretBuffer.CopyFrom(optionalEntropy, attemptOsLock: true);
   }

   /// <inheritdoc />
   public ValueTask<Result<byte[], SecretError>> WrapKeyAsync(
      ReadOnlyMemory<byte> plaintextKey,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ThrowIfDisposed();

      if (!OperatingSystem.IsWindows())
      {
         return ValueTask.FromResult<Result<byte[], SecretError>>(new(
            SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Windows DPAPI is only supported on Windows.")));
      }

      if (plaintextKey.IsEmpty)
      {
         return ValueTask.FromResult<Result<byte[], SecretError>>(new(SecretError.InvalidArgument("Plaintext key must not be empty.")));
      }

      var flags = CryptProtectUiForbidden | (_scope == DpapiScope.LocalMachine ? CryptProtectLocalMachine : 0u);
      var inputSpan = plaintextKey.Span;
      var entropySpan = _entropy is not null ? _entropy.AsSpan() : [];

      DataBlob outputBlob = default;

      try
      {
         fixed (byte* inputPtr = inputSpan)
         fixed (byte* entropyPtr = entropySpan)
         {
            var inputBlob = new DataBlob { Size = inputSpan.Length, Data = inputPtr };
            var entropyBlob = new DataBlob { Size = entropySpan.Length, Data = entropyPtr };

            var ok = CryptProtectData(
               ref inputBlob,
               description: null,
               entropySpan.IsEmpty ? null : &entropyBlob,
               reserved: null,
               promptStruct: null,
               flags,
               out outputBlob);

            if (!ok || outputBlob.Data == null || outputBlob.Size <= 0)
            {
               return ValueTask.FromResult<Result<byte[], SecretError>>(new(
                  SecretError.AuthenticationFailed("Windows DPAPI CryptProtectData failed.")));
            }

            var wrapped = new Span<byte>(outputBlob.Data, outputBlob.Size).ToArray();
            return ValueTask.FromResult<Result<byte[], SecretError>>(new(wrapped));
         }
      }
      finally
      {
         if (outputBlob.Data != null)
         {
            LocalFree(outputBlob.Data);
         }
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretLease, SecretError>> UnwrapKeyAsync(
      ReadOnlyMemory<byte> wrappedKeyBlob,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ThrowIfDisposed();

      if (!OperatingSystem.IsWindows())
      {
         return ValueTask.FromResult<Result<SecretLease, SecretError>>(new(
            SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Windows DPAPI is only supported on Windows.")));
      }

      if (wrappedKeyBlob.IsEmpty)
      {
         return ValueTask.FromResult<Result<SecretLease, SecretError>>(new(SecretError.InvalidArgument("Wrapped key blob must not be empty.")));
      }

      var inputSpan = wrappedKeyBlob.Span;
      var entropySpan = _entropy is not null ? _entropy.AsSpan() : [];

      DataBlob outputBlob = default;

      try
      {
         fixed (byte* inputPtr = inputSpan)
         fixed (byte* entropyPtr = entropySpan)
         {
            var inputBlob = new DataBlob { Size = inputSpan.Length, Data = inputPtr };
            var entropyBlob = new DataBlob { Size = entropySpan.Length, Data = entropyPtr };

            var ok = CryptUnprotectData(
               ref inputBlob,
               description: null,
               entropySpan.IsEmpty ? null : &entropyBlob,
               reserved: null,
               promptStruct: null,
               CryptProtectUiForbidden,
               out outputBlob);

            if (!ok || outputBlob.Data == null || outputBlob.Size <= 0)
            {
               SecretMetrics.RecordAuthFailure("dpapi_unwrap_failed");
               return ValueTask.FromResult<Result<SecretLease, SecretError>>(new(
                  SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Windows DPAPI CryptUnprotectData failed (wrong user/machine scope, entropy mismatch, or corrupted blob).")));
            }

            var plainSpan = new Span<byte>(outputBlob.Data, outputBlob.Size);
            return ValueTask.FromResult<Result<SecretLease, SecretError>>(new(SecretLease.CopyFrom(plainSpan)));
         }
      }
      finally
      {
         if (outputBlob.Data != null)
         {
            CryptographicOperations.ZeroMemory(new Span<byte>(outputBlob.Data, outputBlob.Size));
            LocalFree(outputBlob.Data);
         }
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      _entropy?.Dispose();
   }

   private void ThrowIfDisposed()
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         throw new ObjectDisposedException(nameof(WindowsDpapiKeyWrappingProvider));
      }
   }

   [StructLayout(LayoutKind.Sequential)]
   private struct DataBlob
   {
      public int Size;
      public byte* Data;
   }

   [DllImport("crypt32.dll", SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern bool CryptProtectData(
      ref DataBlob dataIn,
      void* description,
      DataBlob* optionalEntropy,
      void* reserved,
      void* promptStruct,
      uint flags,
      out DataBlob dataOut);

   [DllImport("crypt32.dll", SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern bool CryptUnprotectData(
      ref DataBlob dataIn,
      void* description,
      DataBlob* optionalEntropy,
      void* reserved,
      void* promptStruct,
      uint flags,
      out DataBlob dataOut);

   [DllImport("kernel32.dll", SetLastError = true)]
   private static extern void* LocalFree(void* hMem);
}
