using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Crypto;

/// <summary>
/// Threshold Shamir Secret Sharing over <c>GF(256)</c> with the AES Rijndael irreducible polynomial (<c>x^8 + x^4 + x^3 + x + 1</c>)
/// and SHA-256 integrity tags per share for M-of-N enterprise vault unsealing.
/// </summary>
public static class ShamirSecretSharing
{
   private const uint ShareMagic = 0x42535353;
   private const byte ShareVersion = 1;
   private const int HeaderSizeBytes = 12;
   private const int ChecksumSizeBytes = 32;

   /// <summary>
   /// Splits <paramref name="secret"/> into <paramref name="totalShares"/> shares such that any
   /// <paramref name="threshold"/> distinct shares reconstruct the exact secret while fewer reveal zero information.
   /// </summary>
   public static Result<SecretLease[], SecretError> Split(
      ReadOnlySpan<byte> secret,
      int totalShares,
      int threshold)
   {
      if (secret.IsEmpty)
      {
         return new(SecretError.InvalidArgument("Secret to split must not be empty."));
      }

      if (threshold is < 2 or > 255)
      {
         return new(SecretError.InvalidArgument("Threshold must be between 2 and 255."));
      }

      if (totalShares < threshold || totalShares > 255)
      {
         return new(SecretError.InvalidArgument("Total shares must be between threshold and 255."));
      }

      Span<byte> secretHash = stackalloc byte[ChecksumSizeBytes];
      SHA256.HashData(secret, secretHash);

      Span<byte> coefficients = stackalloc byte[threshold];
      var sharePayloadSize = HeaderSizeBytes + secret.Length + ChecksumSizeBytes;
      var rawShares = new byte[totalShares][];

      for (var i = 0; i < totalShares; i++)
      {
         rawShares[i] = new byte[sharePayloadSize];
         WriteShareHeader(rawShares[i], (byte)(i + 1), (byte)threshold, (byte)totalShares, secret.Length);
      }

      try
      {
         for (var byteIdx = 0; byteIdx < secret.Length; byteIdx++)
         {
            coefficients[0] = secret[byteIdx];
            RandomNumberGenerator.Fill(coefficients[1..]);

            for (var shareIdx = 0; shareIdx < totalShares; shareIdx++)
            {
               var x = (byte)(shareIdx + 1);
               rawShares[shareIdx][HeaderSizeBytes + byteIdx] = EvaluatePolynomial(coefficients, x);
            }
         }

         var leases = new SecretLease[totalShares];

         for (var i = 0; i < totalShares; i++)
         {
            secretHash.CopyTo(rawShares[i].AsSpan(HeaderSizeBytes + secret.Length, ChecksumSizeBytes));
            leases[i] = SecretLease.CopyFrom(rawShares[i]);
         }

         return new(leases);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(coefficients);
         CryptographicOperations.ZeroMemory(secretHash);

         for (var i = 0; i < rawShares.Length; i++)
         {
            CryptographicOperations.ZeroMemory(rawShares[i]);
         }
      }
   }

   /// <summary>
   /// Reconstructs the original secret from at least <c>threshold</c> valid, distinct Shamir shares
   /// and verifies the embedded SHA-256 integrity digest in constant time.
   /// </summary>
   public static Result<SecretLease, SecretError> Combine(IReadOnlyList<SecretLease> shares)
   {
      ArgumentNullException.ThrowIfNull(shares);

      if (shares.Count < 2)
      {
         return new(SecretError.InvalidArgument("At least 2 shares are required to reconstruct a secret."));
      }

      if (shares[0] is null)
      {
         return new(SecretError.InvalidArgument("Shamir share collection must not contain null entries."));
      }

      var firstHeader = ParseShareHeader(shares[0].AsSpan());

      if (firstHeader.Failed)
      {
         return new(firstHeader.Error);
      }

      var expectedThreshold = firstHeader.Success.Threshold;
      var expectedTotal = firstHeader.Success.TotalShares;
      var secretLength = firstHeader.Success.SecretLength;
      var expectedChecksum = shares[0].AsSpan().Slice(HeaderSizeBytes + secretLength, ChecksumSizeBytes);

      if (shares.Count < expectedThreshold)
      {
         return new(SecretError.Create(
            SecretErrorCode.InvalidUnsealKey,
            $"Insufficient Shamir shares: received {shares.Count.ToString(CultureInfo.InvariantCulture)}, threshold is {expectedThreshold.ToString(CultureInfo.InvariantCulture)}."));
      }

      var count = expectedThreshold;
      Span<byte> xCoords = stackalloc byte[count];
      Span<ulong> seenBitmap = stackalloc ulong[4];

      for (var i = 0; i < count; i++)
      {
         if (shares[i] is null)
         {
            return new(SecretError.InvalidArgument("Shamir share collection must not contain null entries."));
         }

         var span = shares[i].AsSpan();
         var parsed = ParseShareHeader(span);

         if (parsed.Failed)
         {
            return new(parsed.Error);
         }

         var info = parsed.Success;

         if (info.Threshold != expectedThreshold || info.TotalShares != expectedTotal || info.SecretLength != secretLength)
         {
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Shamir shares belong to incompatible split sets."));
         }

         var shareChecksum = span.Slice(HeaderSizeBytes + secretLength, ChecksumSizeBytes);

         if (!CryptographicOperations.FixedTimeEquals(expectedChecksum, shareChecksum))
         {
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Shamir share checksum mismatch across split set."));
         }

         var wordIndex = info.Index >> 6;
         var bitMask = 1UL << (info.Index & 63);

         if ((seenBitmap[wordIndex] & bitMask) != 0)
         {
            return new(SecretError.Create(
               SecretErrorCode.InvalidUnsealKey,
               $"Duplicate Shamir share index {info.Index.ToString(CultureInfo.InvariantCulture)}."));
         }

         seenBitmap[wordIndex] |= bitMask;
         xCoords[i] = info.Index;
      }

      using var reconstructed = new SpanOwner<byte>(secretLength, clearArray: true);
      Span<byte> yCoords = stackalloc byte[count];
      Span<byte> computedHash = stackalloc byte[ChecksumSizeBytes];

      try
      {
         for (var byteIdx = 0; byteIdx < secretLength; byteIdx++)
         {
            for (var i = 0; i < count; i++)
            {
               yCoords[i] = shares[i].AsSpan()[HeaderSizeBytes + byteIdx];
            }

            reconstructed.Span[byteIdx] = InterpolateAtZero(xCoords, yCoords);
         }

         SHA256.HashData(reconstructed.Span, computedHash);

         if (!CryptographicOperations.FixedTimeEquals(computedHash, expectedChecksum))
         {
            return new(SecretError.AuthenticationFailed("Reconstructed secret failed integrity verification (tampered or mismatched share)."));
         }

         return new(SecretLease.CopyFrom(reconstructed.Span));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(reconstructed.Span);
         CryptographicOperations.ZeroMemory(yCoords);
         CryptographicOperations.ZeroMemory(computedHash);
      }
   }

   /// <summary>Inspects a Shamir share header without exposing secret bytes.</summary>
   public static Result<ShamirShareHeader, SecretError> InspectShare(ReadOnlySpan<byte> shareBytes)
      => ParseShareHeader(shareBytes);

   private static void WriteShareHeader(Span<byte> destination, byte index, byte threshold, byte totalShares, int secretLength)
   {
      BinaryPrimitives.WriteUInt32BigEndian(destination[0..4], ShareMagic);
      destination[4] = ShareVersion;
      destination[5] = index;
      destination[6] = threshold;
      destination[7] = totalShares;
      BinaryPrimitives.WriteInt32BigEndian(destination[8..12], secretLength);
   }

   private static Result<ShamirShareHeader, SecretError> ParseShareHeader(ReadOnlySpan<byte> share)
   {
      if (share.Length < HeaderSizeBytes + ChecksumSizeBytes + 1)
      {
         return new(SecretError.CorruptedData("Shamir share is truncated."));
      }

      var magic = BinaryPrimitives.ReadUInt32BigEndian(share[0..4]);

      if (magic != ShareMagic)
      {
         return new(SecretError.CorruptedData("Invalid Shamir share header."));
      }

      var version = share[4];

      if (version != ShareVersion)
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedVersion,
            $"Unsupported Shamir share version {version.ToString(CultureInfo.InvariantCulture)}."));
      }

      var index = share[5];
      var threshold = share[6];
      var totalShares = share[7];
      var secretLength = BinaryPrimitives.ReadInt32BigEndian(share[8..12]);

      if (index == 0 || threshold < 2 || totalShares < threshold || secretLength <= 0)
      {
         return new(SecretError.CorruptedData("Invalid Shamir share metadata."));
      }

      if (share.Length != HeaderSizeBytes + secretLength + ChecksumSizeBytes)
      {
         return new(SecretError.CorruptedData("Shamir share byte length mismatch."));
      }

      return new(new ShamirShareHeader(index, threshold, totalShares, secretLength));
   }

   private static byte EvaluatePolynomial(ReadOnlySpan<byte> coefficients, byte x)
   {
      byte result = 0;

      for (var i = coefficients.Length - 1; i >= 0; i--)
      {
         result = (byte)(GfMultiply(result, x) ^ coefficients[i]);
      }

      return result;
   }

   private static byte InterpolateAtZero(ReadOnlySpan<byte> xs, ReadOnlySpan<byte> ys)
   {
      byte secret = 0;

      for (var i = 0; i < xs.Length; i++)
      {
         byte numerator = 1;
         byte denominator = 1;

         for (var j = 0; j < xs.Length; j++)
         {
            if (i == j)
            {
               continue;
            }

            numerator = GfMultiply(numerator, xs[j]);
            denominator = GfMultiply(denominator, (byte)(xs[i] ^ xs[j]));
         }

         var basis = GfMultiply(numerator, GfInverse(denominator));
         secret ^= GfMultiply(ys[i], basis);
      }

      return secret;
   }

   private static byte GfMultiply(byte a, byte b)
   {
      byte product = 0;

      for (var i = 0; i < 8; i++)
      {
         var mask = (byte)-(b & 1);
         product ^= (byte)(a & mask);

         var highBit = (byte)(a & 0x80);
         a <<= 1;

         var reduceMask = (byte)-(highBit >> 7);
         a ^= (byte)(0x1B & reduceMask);

         b >>= 1;
      }

      return product;
   }

   private static byte GfInverse(byte a)
   {
      if (a == 0)
      {
         throw new CryptographicException("Division by zero in GF(256).");
      }

      byte result = 1;
      byte power = a;

      for (var i = 0; i < 7; i++)
      {
         power = GfMultiply(power, power);
         result = GfMultiply(result, power);
      }

      return result;
   }
}
