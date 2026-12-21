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
   private const int BlindingSaltSizeBytes = 32;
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

      int sharedPayloadLength;
      int sharePayloadSize;

      try
      {
         sharedPayloadLength = checked(secret.Length + BlindingSaltSizeBytes);
         sharePayloadSize = checked(HeaderSizeBytes + sharedPayloadLength + ChecksumSizeBytes);
      }
      catch (OverflowException)
      {
         return new(SecretError.InvalidArgument("Secret length exceeds maximum shareable size."));
      }

      Span<byte> blindingSalt = stackalloc byte[BlindingSaltSizeBytes];
      Span<byte> commitment = stackalloc byte[ChecksumSizeBytes];
      Span<byte> coefficients = stackalloc byte[threshold];
      var rawShares = new byte[totalShares][];

      for (var i = 0; i < totalShares; i++)
      {
         rawShares[i] = new byte[sharePayloadSize];
         WriteShareHeader(rawShares[i], (byte)(i + 1), (byte)threshold, (byte)totalShares, secret.Length);
      }

      try
      {
         RandomNumberGenerator.Fill(blindingSalt);
         ComputeCommitment(blindingSalt, (byte)threshold, (byte)totalShares, secret, commitment);

         for (var byteIdx = 0; byteIdx < sharedPayloadLength; byteIdx++)
         {
            coefficients[0] = byteIdx < secret.Length
               ? secret[byteIdx]
               : blindingSalt[byteIdx - secret.Length];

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
            commitment.CopyTo(rawShares[i].AsSpan(HeaderSizeBytes + sharedPayloadLength, ChecksumSizeBytes));
            leases[i] = SecretLease.CopyFrom(rawShares[i]);
         }

         return new(leases);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(blindingSalt);
         CryptographicOperations.ZeroMemory(commitment);
         CryptographicOperations.ZeroMemory(coefficients);

         for (var i = 0; i < rawShares.Length; i++)
         {
            CryptographicOperations.ZeroMemory(rawShares[i]);
         }
      }
   }

   /// <summary>
   /// Reconstructs the original secret from at least <c>threshold</c> valid, distinct Shamir shares
   /// and verifies the secret-shared commitment digest in constant time.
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
      var sharedPayloadLength = secretLength + BlindingSaltSizeBytes;
      var commitmentOffset = HeaderSizeBytes + sharedPayloadLength;
      var expectedCommitment = shares[0].AsSpan().Slice(commitmentOffset, ChecksumSizeBytes);

      if (shares.Count < expectedThreshold)
      {
         return new(SecretError.Create(
            SecretErrorCode.InvalidUnsealKey,
            $"Insufficient Shamir shares: received {shares.Count.ToString(CultureInfo.InvariantCulture)}, threshold is {expectedThreshold.ToString(CultureInfo.InvariantCulture)}."));
      }

      var totalProvided = shares.Count;
      Span<byte> allXCoords = totalProvided <= 255 ? stackalloc byte[totalProvided] : new byte[totalProvided];
      Span<ulong> seenBitmap = stackalloc ulong[4];

      for (var i = 0; i < totalProvided; i++)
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

         var shareCommitment = span.Slice(commitmentOffset, ChecksumSizeBytes);

         if (!CryptographicOperations.FixedTimeEquals(expectedCommitment, shareCommitment))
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
         allXCoords[i] = info.Index;
      }

      var count = expectedThreshold;
      var xCoords = allXCoords[..count];

      using var reconstructed = new SpanOwner<byte>(sharedPayloadLength, clearArray: true);
      Span<byte> yCoords = stackalloc byte[count];
      Span<byte> computedCommitment = stackalloc byte[ChecksumSizeBytes];

      try
      {
         for (var byteIdx = 0; byteIdx < sharedPayloadLength; byteIdx++)
         {
            for (var i = 0; i < count; i++)
            {
               yCoords[i] = shares[i].AsSpan()[HeaderSizeBytes + byteIdx];
            }

            reconstructed.Span[byteIdx] = InterpolateAt(xCoords, yCoords, targetX: 0);

            for (var extra = count; extra < totalProvided; extra++)
            {
               var expectedY = InterpolateAt(xCoords, yCoords, allXCoords[extra]);
               var actualY = shares[extra].AsSpan()[HeaderSizeBytes + byteIdx];

               if (expectedY != actualY)
               {
                  return new(SecretError.AuthenticationFailed("Reconstructed secret failed integrity verification (tampered or mismatched share)."));
               }
            }
         }

         var reconstructedSecret = reconstructed.Span[..secretLength];
         var reconstructedSalt = reconstructed.Span.Slice(secretLength, BlindingSaltSizeBytes);

         ComputeCommitment(reconstructedSalt, expectedThreshold, expectedTotal, reconstructedSecret, computedCommitment);

         if (!CryptographicOperations.FixedTimeEquals(computedCommitment, expectedCommitment))
         {
            return new(SecretError.AuthenticationFailed("Reconstructed secret failed integrity verification (tampered or mismatched share)."));
         }

         return new(SecretLease.CopyFrom(reconstructedSecret));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(reconstructed.Span);
         CryptographicOperations.ZeroMemory(yCoords);
         CryptographicOperations.ZeroMemory(computedCommitment);
      }
   }

   /// <summary>Inspects a Shamir share header without exposing secret bytes.</summary>
   public static Result<ShamirShareHeader, SecretError> InspectShare(ReadOnlySpan<byte> shareBytes)
      => ParseShareHeader(shareBytes);

   internal static bool HaveMatchingCommitment(ReadOnlySpan<byte> shareA, ReadOnlySpan<byte> shareB)
   {
      var headerA = ParseShareHeader(shareA);
      var headerB = ParseShareHeader(shareB);

      if (headerA.Failed || headerB.Failed)
      {
         return false;
      }

      if (headerA.Success.Threshold != headerB.Success.Threshold
         || headerA.Success.TotalShares != headerB.Success.TotalShares
         || headerA.Success.SecretLength != headerB.Success.SecretLength)
      {
         return false;
      }

      var commitmentOffset = HeaderSizeBytes + headerA.Success.SecretLength + BlindingSaltSizeBytes;
      return CryptographicOperations.FixedTimeEquals(
         shareA.Slice(commitmentOffset, ChecksumSizeBytes),
         shareB.Slice(commitmentOffset, ChecksumSizeBytes));
   }

   private static void ComputeCommitment(
      ReadOnlySpan<byte> blindingSalt,
      byte threshold,
      byte totalShares,
      ReadOnlySpan<byte> secret,
      Span<byte> destination)
   {
      var inputLength = 8 + 1 + 1 + 4 + secret.Length;
      Span<byte> stackBuf = stackalloc byte[128];
      using var owner = inputLength <= 128
         ? new SpanOwner<byte>(stackBuf[..inputLength])
         : new SpanOwner<byte>(inputLength, clearArray: true);

      try
      {
         var span = owner.Span;
         "BSSS-V1:"u8.CopyTo(span);
         span[8] = threshold;
         span[9] = totalShares;
         BinaryPrimitives.WriteInt32BigEndian(span[10..14], secret.Length);
         secret.CopyTo(span[14..]);

         HMACSHA256.HashData(blindingSalt, span, destination);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(owner.Span);
      }
   }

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
      const int fixedOverhead = HeaderSizeBytes + BlindingSaltSizeBytes + ChecksumSizeBytes;

      if (share.Length < fixedOverhead + 1)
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

      if (index == 0 || threshold < 2 || totalShares < threshold || index > totalShares || secretLength <= 0)
      {
         return new(SecretError.CorruptedData("Invalid Shamir share metadata."));
      }

      if (share.Length - fixedOverhead != secretLength)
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

   private static byte InterpolateAt(ReadOnlySpan<byte> xs, ReadOnlySpan<byte> ys, byte targetX)
   {
      byte result = 0;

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

            numerator = GfMultiply(numerator, (byte)(targetX ^ xs[j]));
            denominator = GfMultiply(denominator, (byte)(xs[i] ^ xs[j]));
         }

         var basis = GfMultiply(numerator, GfInverse(denominator));
         result ^= GfMultiply(ys[i], basis);
      }

      return result;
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
