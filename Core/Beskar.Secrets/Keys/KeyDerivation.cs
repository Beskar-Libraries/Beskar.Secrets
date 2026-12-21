using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Keys;

/// <summary>
/// Allocation-conscious cryptographic primitives for HKDF subkey derivation, passphrase stretching,
/// HMAC signing/verification, and prefixed API token generation.
/// </summary>
public static class KeyDerivation
{
   /// <summary>Recommended default PBKDF2-SHA512 iteration count for passphrase-sealed vaults.</summary>
   public const int DefaultPassphraseIterations = 310_000;

   /// <summary>Derives a purpose-bound subkey using HKDF-SHA256 directly into <paramref name="destination"/>.</summary>
   public static void DeriveSubkey(
      ReadOnlySpan<byte> masterKey,
      ReadOnlySpan<byte> salt,
      ReadOnlySpan<byte> info,
      Span<byte> destination)
   {
      if (masterKey.IsEmpty)
      {
         throw new ArgumentException("Master key must not be empty.", nameof(masterKey));
      }

      if (destination.IsEmpty)
      {
         throw new ArgumentException("Destination buffer must not be empty.", nameof(destination));
      }

      HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, destination, salt, info);
   }

   /// <summary>Derives a 256-bit vault sealing key from a passphrase and random salt using PBKDF2-SHA512.</summary>
   public static void DeriveKeyFromPassphrase(
      ReadOnlySpan<char> passphrase,
      ReadOnlySpan<byte> salt,
      int iterations,
      Span<byte> destination)
   {
      if (passphrase.IsEmpty)
      {
         throw new ArgumentException("Passphrase must not be empty.", nameof(passphrase));
      }

      ArgumentOutOfRangeException.ThrowIfLessThan(iterations, 1_000);

      if (salt.IsEmpty)
      {
         throw new ArgumentException("Salt must not be empty.", nameof(salt));
      }

      if (destination.IsEmpty)
      {
         throw new ArgumentException("Destination buffer must not be empty.", nameof(destination));
      }

      var byteCount = Encoding.UTF8.GetByteCount(passphrase);
      var passwordBytes = byteCount <= 256 ? stackalloc byte[byteCount] : new byte[byteCount];

      try
      {
         Encoding.UTF8.GetBytes(passphrase, passwordBytes);
         Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, destination, iterations, HashAlgorithmName.SHA512);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(passwordBytes);
      }
   }

   /// <summary>Computes an HMAC-SHA256 tag into <paramref name="destination"/> (must be at least 32 bytes).</summary>
   public static int ComputeHmacSha256(
      ReadOnlySpan<byte> key,
      ReadOnlySpan<byte> payload,
      Span<byte> destination)
      => HMACSHA256.HashData(key, payload, destination);

   /// <summary>Verifies an HMAC-SHA256 tag in constant time.</summary>
   public static bool VerifyHmacSha256(
      ReadOnlySpan<byte> key,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> expectedTag)
   {
      if (expectedTag.Length != HMACSHA256.HashSizeInBytes)
      {
         return false;
      }

      Span<byte> computed = stackalloc byte[HMACSHA256.HashSizeInBytes];

      try
      {
         HMACSHA256.HashData(key, payload, computed);
         return CryptographicOperations.FixedTimeEquals(computed, expectedTag);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(computed);
      }
   }

   /// <summary>
   /// Generates a cryptographically strong prefixed API key (for example, <c>bsk_live_...</c>)
   /// returned inside a redacted, disposable <see cref="SecretLease"/>.
   /// </summary>
   public static SecretLease GeneratePrefixedApiKey(string prefix, int randomBytes = 32)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(prefix);
      ArgumentOutOfRangeException.ThrowIfLessThan(randomBytes, 16);

      var entropy = randomBytes <= 64
         ? stackalloc byte[randomBytes] : new byte[randomBytes];

      try
      {
         RandomNumberGenerator.Fill(entropy);
         var encodedLength = Base64Url.GetEncodedLength(randomBytes);
         var prefixByteCount = Encoding.UTF8.GetByteCount(prefix);
         var totalLength = prefixByteCount + encodedLength;

         var combined = totalLength <= 256
            ? stackalloc byte[totalLength] : new byte[totalLength];

         try
         {
            Encoding.UTF8.GetBytes(prefix, combined);
            Base64Url.EncodeToUtf8(entropy, combined[prefixByteCount..], out _, out _);
            return SecretLease.CopyFrom(combined);
         }
         finally
         {
            CryptographicOperations.ZeroMemory(combined);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(entropy);
      }
   }
}
