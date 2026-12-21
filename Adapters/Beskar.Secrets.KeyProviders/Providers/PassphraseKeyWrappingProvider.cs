using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Keys;

namespace Beskar.Secrets.KeyProviders.Providers;

/// <summary>
/// Cross-platform <see cref="IKeyWrappingProvider"/> that wraps root keys using PBKDF2-SHA512 and AES-256-GCM.
/// </summary>
public sealed class PassphraseKeyWrappingProvider : IKeyWrappingProvider, IDisposable
{
   private const uint WireMagic = 0x42535057;
   private const byte WireVersion = 1;
   private const int SaltLength = 32;
   private const int HeaderLength = 4 + 1 + 4 + SaltLength + AeadCipher.NonceSizeBytes + AeadCipher.TagSizeBytes + 4;
   private const int MinPassphraseIterations = 1_000;
   private const int DefaultMaxAcceptedUnwrapIterations = 2_000_000;
   private const int MaxPassphraseIterations = 10_000_000;

   private readonly Lock _disposeGate = new();
   private readonly PinnedSecretBuffer _passphraseUtf8;
   private readonly int _passphraseLength;
   private readonly int _iterations;
   private readonly int _maxAcceptedUnwrapIterations;
   private int _disposed;

   /// <summary>Initializes a new <see cref="PassphraseKeyWrappingProvider"/>.</summary>
   public PassphraseKeyWrappingProvider(
      ReadOnlySpan<char> passphrase,
      int iterations = KeyDerivation.DefaultPassphraseIterations)
      : this(passphrase, iterations, Math.Max(DefaultMaxAcceptedUnwrapIterations, iterations))
   {
   }

   /// <summary>Initializes a new <see cref="PassphraseKeyWrappingProvider"/> with an explicit maximum accepted unwrap iteration bound.</summary>
   public PassphraseKeyWrappingProvider(
      ReadOnlySpan<char> passphrase,
      int iterations,
      int maxAcceptedUnwrapIterations)
   {
      if (passphrase.IsEmpty)
      {
         throw new ArgumentException("Passphrase must not be empty.", nameof(passphrase));
      }

      ArgumentOutOfRangeException.ThrowIfLessThan(iterations, MinPassphraseIterations);
      ArgumentOutOfRangeException.ThrowIfGreaterThan(iterations, MaxPassphraseIterations);
      ArgumentOutOfRangeException.ThrowIfLessThan(maxAcceptedUnwrapIterations, MinPassphraseIterations);
      ArgumentOutOfRangeException.ThrowIfGreaterThan(maxAcceptedUnwrapIterations, MaxPassphraseIterations);

      var byteCount = Encoding.UTF8.GetByteCount(passphrase);
      Span<byte> utf8 = byteCount <= 256 ? stackalloc byte[byteCount] : new byte[byteCount];

      try
      {
         Encoding.UTF8.GetBytes(passphrase, utf8);
         _passphraseUtf8 = PinnedSecretBuffer.CopyFrom(utf8, attemptOsLock: true);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(utf8);
      }

      _passphraseLength = byteCount;
      _iterations = iterations;
      _maxAcceptedUnwrapIterations = maxAcceptedUnwrapIterations;
   }

   /// <inheritdoc />
   public ValueTask<Result<byte[], SecretError>> WrapKeyAsync(
      ReadOnlyMemory<byte> plaintextKey,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ThrowIfDisposed();

      if (plaintextKey.IsEmpty)
      {
         return ValueTask.FromResult<Result<byte[], SecretError>>(new(SecretError.InvalidArgument("Plaintext key must not be empty.")));
      }

      Span<byte> salt = stackalloc byte[SaltLength];
      Span<byte> nonce = stackalloc byte[AeadCipher.NonceSizeBytes];
      Span<byte> kek = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> tag = stackalloc byte[AeadCipher.TagSizeBytes];

      try
      {
         RandomNumberGenerator.Fill(salt);
         RandomNumberGenerator.Fill(nonce);
         DeriveKek(salt, _iterations, kek);

         var output = new byte[checked(HeaderLength + plaintextKey.Length)];
         BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(0, 4), WireMagic);
         output[4] = WireVersion;
         BinaryPrimitives.WriteInt32BigEndian(output.AsSpan(5, 4), _iterations);
         salt.CopyTo(output.AsSpan(9, SaltLength));
         nonce.CopyTo(output.AsSpan(41, AeadCipher.NonceSizeBytes));

         var aad = output.AsSpan(0, 41 + AeadCipher.NonceSizeBytes);
         var ciphertext = output.AsSpan(HeaderLength, plaintextKey.Length);
         var enc = AeadCipher.Encrypt(CipherAlgorithm.Aes256Gcm, kek, nonce, plaintextKey.Span, ciphertext, tag, aad);

         if (enc.Failed)
         {
            return ValueTask.FromResult<Result<byte[], SecretError>>(new(enc.Error));
         }

         tag.CopyTo(output.AsSpan(53, AeadCipher.TagSizeBytes));
         BinaryPrimitives.WriteInt32BigEndian(output.AsSpan(69, 4), plaintextKey.Length);

         return ValueTask.FromResult<Result<byte[], SecretError>>(new(output));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(kek);
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretLease, SecretError>> UnwrapKeyAsync(
      ReadOnlyMemory<byte> wrappedKeyBlob,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ThrowIfDisposed();

      var span = wrappedKeyBlob.Span;

      if (span.Length < HeaderLength)
      {
         return ValueTask.FromResult<Result<SecretLease, SecretError>>(new(
            SecretError.CorruptedData("Wrapped passphrase blob is truncated.")));
      }

      if (BinaryPrimitives.ReadUInt32BigEndian(span[0..4]) != WireMagic || span[4] != WireVersion)
      {
         return ValueTask.FromResult<Result<SecretLease, SecretError>>(new(
            SecretError.CorruptedData("Invalid wrapped passphrase blob header.")));
      }

      var iterations = BinaryPrimitives.ReadInt32BigEndian(span[5..9]);
      var salt = span.Slice(9, SaltLength);
      var nonce = span.Slice(41, AeadCipher.NonceSizeBytes);
      var tag = span.Slice(53, AeadCipher.TagSizeBytes);
      var cipherLen = BinaryPrimitives.ReadInt32BigEndian(span[69..73]);

      if (iterations < MinPassphraseIterations
         || iterations > _maxAcceptedUnwrapIterations
         || cipherLen <= 0
         || span.Length - HeaderLength != cipherLen)
      {
         return ValueTask.FromResult<Result<SecretLease, SecretError>>(new(
            SecretError.CorruptedData("Wrapped passphrase blob header or length is invalid.")));
      }

      Span<byte> kek = stackalloc byte[AeadCipher.KeySizeBytes];
      using var plainOwner = new SpanOwner<byte>(cipherLen, clearArray: true);

      try
      {
         DeriveKek(salt, iterations, kek);

         var aad = span[..(41 + AeadCipher.NonceSizeBytes)];
         var ciphertext = span.Slice(HeaderLength, cipherLen);
         var dec = AeadCipher.Decrypt(CipherAlgorithm.Aes256Gcm, kek, nonce, ciphertext, tag, plainOwner.Span, aad);

         if (dec.Failed)
         {
            SecretMetrics.RecordAuthFailure("passphrase_unwrap_failed");
            return ValueTask.FromResult<Result<SecretLease, SecretError>>(new(
               SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Invalid passphrase or corrupted wrapped key blob.")));
         }

         return ValueTask.FromResult<Result<SecretLease, SecretError>>(new(SecretLease.CopyFrom(plainOwner.Span)));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(kek);
         CryptographicOperations.ZeroMemory(plainOwner.Span);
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
         _passphraseUtf8.Dispose();
      }
   }

   private void DeriveKek(ReadOnlySpan<byte> salt, int iterations, Span<byte> destination)
   {
      using var owner = _passphraseLength > 256 ? new SpanOwner<byte>(_passphraseLength, clearArray: true) : default;
      var copy = _passphraseLength <= 256 ? stackalloc byte[_passphraseLength] : owner.Span;

      try
      {
         lock (_disposeGate)
         {
            ThrowIfDisposed();
            _passphraseUtf8.AsSpan().CopyTo(copy);
         }

         Rfc2898DeriveBytes.Pbkdf2(copy, salt, destination, iterations, HashAlgorithmName.SHA512);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(copy);
      }
   }

   private void ThrowIfDisposed()
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         throw new ObjectDisposedException(nameof(PassphraseKeyWrappingProvider));
      }
   }
}
