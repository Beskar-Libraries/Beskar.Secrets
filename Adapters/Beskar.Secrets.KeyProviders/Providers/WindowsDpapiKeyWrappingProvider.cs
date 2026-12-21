using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Beskar.Memory.Owners;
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
   private static ReadOnlySpan<byte> ScopeEntropyPrefix => "BSK-DPAPI-v1:"u8;

   private readonly Lock _disposeGate = new();
   private readonly DpapiScope _scope;
   private readonly PinnedSecretBuffer? _entropy;
   private readonly int _entropyLength;
   private int _disposed;

   /// <summary>Initializes a new <see cref="WindowsDpapiKeyWrappingProvider"/>.</summary>
   /// <param name="scope">DPAPI user or machine protection scope.</param>
   /// <param name="optionalEntropy">Optional additional secret entropy bound into DPAPI wrap and unwrap operations.</param>
   public WindowsDpapiKeyWrappingProvider(
      DpapiScope scope = DpapiScope.CurrentUser,
      ReadOnlySpan<byte> optionalEntropy = default)
      : this(scope, optionalEntropy, bindScopeToEntropy: true)
   {
   }

   /// <summary>Initializes a new <see cref="WindowsDpapiKeyWrappingProvider"/> with explicit control over scope-bound entropy isolation.</summary>
   /// <param name="scope">DPAPI user or machine protection scope.</param>
   /// <param name="optionalEntropy">Optional additional secret entropy bound into DPAPI wrap and unwrap operations.</param>
   /// <param name="bindScopeToEntropy">When <see langword="true"/> (default), binds <paramref name="scope"/> into DPAPI entropy so <see cref="DpapiScope.CurrentUser"/> and <see cref="DpapiScope.LocalMachine"/> blobs cannot cross-unwrap.</param>
   public WindowsDpapiKeyWrappingProvider(
      DpapiScope scope,
      ReadOnlySpan<byte> optionalEntropy,
      bool bindScopeToEntropy)
   {
      if (!scope.IsFastDefined())
      {
         throw new ArgumentOutOfRangeException(nameof(scope), "Unsupported DPAPI scope.");
      }

      _scope = scope;

      if (!bindScopeToEntropy)
      {
         _entropyLength = optionalEntropy.Length;
         _entropy = optionalEntropy.IsEmpty ? null : PinnedSecretBuffer.CopyFrom(optionalEntropy, attemptOsLock: true);
         return;
      }

      var effectiveLength = checked(ScopeEntropyPrefix.Length + 1 + optionalEntropy.Length);
      using var owner = effectiveLength > 256 ? new SpanOwner<byte>(effectiveLength, clearArray: true) : default;
      var effective = effectiveLength <= 256 ? stackalloc byte[effectiveLength] : owner.Span;

      try
      {
         ScopeEntropyPrefix.CopyTo(effective);
         effective[ScopeEntropyPrefix.Length] = (byte)scope;

         if (!optionalEntropy.IsEmpty)
         {
            optionalEntropy.CopyTo(effective[(ScopeEntropyPrefix.Length + 1)..]);
         }

         _entropyLength = effectiveLength;
         _entropy = PinnedSecretBuffer.CopyFrom(effective, attemptOsLock: true);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(effective);
      }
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

      using var entropyOwner = _entropyLength > 256 ? new SpanOwner<byte>(_entropyLength, clearArray: true) : default;
      var entropySpan = _entropyLength == 0
         ? Span<byte>.Empty
         : _entropyLength <= 256
            ? stackalloc byte[_entropyLength]
            : entropyOwner.Span;

      DataBlob outputBlob = default;

      try
      {
         CopyEntropyLocked(entropySpan);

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
         if (!entropySpan.IsEmpty)
         {
            CryptographicOperations.ZeroMemory(entropySpan);
         }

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
      using var entropyOwner = _entropyLength > 256 ? new SpanOwner<byte>(_entropyLength, clearArray: true) : default;
      var entropySpan = _entropyLength == 0
         ? Span<byte>.Empty
         : _entropyLength <= 256
            ? stackalloc byte[_entropyLength]
            : entropyOwner.Span;

      DataBlob outputBlob = default;

      try
      {
         CopyEntropyLocked(entropySpan);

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
         if (!entropySpan.IsEmpty)
         {
            CryptographicOperations.ZeroMemory(entropySpan);
         }

         if (outputBlob.Data != null)
         {
            if (outputBlob.Size > 0)
            {
               CryptographicOperations.ZeroMemory(new Span<byte>(outputBlob.Data, outputBlob.Size));
            }

            LocalFree(outputBlob.Data);
         }
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      lock (_disposeGate)
      {
         if (_disposed != 0)
         {
            return;
         }

         Volatile.Write(ref _disposed, 1);
         _entropy?.Dispose();
      }
   }

   private void CopyEntropyLocked(Span<byte> destination)
   {
      lock (_disposeGate)
      {
         ThrowIfDisposed();

         if (_entropy is not null && !destination.IsEmpty)
         {
            _entropy.AsSpan().CopyTo(destination);
         }
      }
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
