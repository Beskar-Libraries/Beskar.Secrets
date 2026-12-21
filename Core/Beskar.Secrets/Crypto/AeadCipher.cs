using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Crypto;

/// <summary>
/// Allocation-free span-based AEAD cipher wrapper supporting AES-256-GCM and ChaCha20-Poly1305.
/// </summary>
public static class AeadCipher
{
   /// <summary>Required key length in bytes (256 bits).</summary>
   public const int KeySizeBytes = 32;

   /// <summary>Standard nonce length in bytes (96 bits).</summary>
   public const int NonceSizeBytes = 12;

   /// <summary>Authentication tag length in bytes (128 bits).</summary>
   public const int TagSizeBytes = 16;

   /// <summary>Encrypts <paramref name="plaintext"/> into <paramref name="ciphertext"/> and writes the 16-byte authentication tag into <paramref name="tag"/>.</summary>
   public static VoidResult<SecretError> Encrypt(
      CipherAlgorithm algorithm,
      ReadOnlySpan<byte> key,
      ReadOnlySpan<byte> nonce,
      ReadOnlySpan<byte> plaintext,
      Span<byte> ciphertext,
      Span<byte> tag,
      ReadOnlySpan<byte> associatedData = default)
   {
      if (key.Length != KeySizeBytes)
      {
         return new(SecretError.InvalidArgument("AEAD key must be 32 bytes."));
      }

      if (nonce.Length != NonceSizeBytes)
      {
         return new(SecretError.InvalidArgument("AEAD nonce must be 12 bytes."));
      }

      if (tag.Length != TagSizeBytes)
      {
         return new(SecretError.InvalidArgument("AEAD tag buffer must be 16 bytes."));
      }

      if (ciphertext.Length < plaintext.Length)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Ciphertext destination buffer is too small."));
      }

      var target = ciphertext[..plaintext.Length];

      switch (algorithm)
      {
         case CipherAlgorithm.Aes256Gcm:
         {
            if (!AesGcm.IsSupported)
            {
               return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "AES-GCM is not supported on this platform."));
            }

            using var aes = new AesGcm(key, TagSizeBytes);
            aes.Encrypt(nonce, plaintext, target, tag, associatedData);
            return new();
         }

         case CipherAlgorithm.ChaCha20Poly1305:
         {
            if (!ChaCha20Poly1305.IsSupported)
            {
               return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "ChaCha20-Poly1305 is not supported on this platform."));
            }

            using var chacha = new ChaCha20Poly1305(key);
            chacha.Encrypt(nonce, plaintext, target, tag, associatedData);
            return new();
         }

         default:
            return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported cipher algorithm."));
      }
   }

   /// <summary>
   /// Authenticates and decrypts <paramref name="ciphertext"/> into <paramref name="plaintext"/>.
   /// Clears <paramref name="plaintext"/> and fails closed if authentication fails.
   /// </summary>
   public static VoidResult<SecretError> Decrypt(
      CipherAlgorithm algorithm,
      ReadOnlySpan<byte> key,
      ReadOnlySpan<byte> nonce,
      ReadOnlySpan<byte> ciphertext,
      ReadOnlySpan<byte> tag,
      Span<byte> plaintext,
      ReadOnlySpan<byte> associatedData = default)
   {
      if (key.Length != KeySizeBytes)
      {
         return new(SecretError.InvalidArgument("AEAD key must be 32 bytes."));
      }

      if (nonce.Length != NonceSizeBytes)
      {
         return new(SecretError.InvalidArgument("AEAD nonce must be 12 bytes."));
      }

      if (tag.Length != TagSizeBytes)
      {
         return new(SecretError.AuthenticationFailed("Invalid authentication tag length."));
      }

      if (plaintext.Length < ciphertext.Length)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Plaintext destination buffer is too small."));
      }

      var target = plaintext[..ciphertext.Length];

      try
      {
         switch (algorithm)
         {
            case CipherAlgorithm.Aes256Gcm:
            {
               if (!AesGcm.IsSupported)
               {
                  return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "AES-GCM is not supported on this platform."));
               }

               using var aes = new AesGcm(key, TagSizeBytes);
               aes.Decrypt(nonce, ciphertext, tag, target, associatedData);
               return new();
            }

            case CipherAlgorithm.ChaCha20Poly1305:
            {
               if (!ChaCha20Poly1305.IsSupported)
               {
                  return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "ChaCha20-Poly1305 is not supported on this platform."));
               }

               using var chacha = new ChaCha20Poly1305(key);
               chacha.Decrypt(nonce, ciphertext, tag, target, associatedData);
               return new();
            }

            default:
               return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported cipher algorithm."));
         }
      }
      catch (AuthenticationTagMismatchException)
      {
         CryptographicOperations.ZeroMemory(target);
         return new(SecretError.AuthenticationFailed());
      }
      catch (CryptographicException)
      {
         CryptographicOperations.ZeroMemory(target);
         return new(SecretError.AuthenticationFailed());
      }
   }
}
