using System.Security.Cryptography;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Tests;

public sealed class ShamirSecretSharingTests
{
   [Test]
   [Arguments(2, 2, 1)]
   [Arguments(3, 2, 16)]
   [Arguments(5, 2, 32)]
   [Arguments(5, 3, 32)]
   [Arguments(6, 4, 32)]
   [Arguments(7, 3, 48)]
   [Arguments(8, 5, 64)]
   [Arguments(10, 2, 32)]
   [Arguments(10, 8, 32)]
   [Arguments(5, 5, 128)]
   public async Task SplitAndCombineReconstructExactSecretAcrossThresholdCombinations(
      int totalShares,
      int threshold,
      int secretLength)
   {
      var secret = new byte[secretLength];
      RandomNumberGenerator.Fill(secret);

      var split = ShamirSecretSharing.Split(secret, totalShares, threshold);
      await Assert.That(split.IsSuccess).IsTrue();
      var shares = split.Success!;

      try
      {
         await Assert.That(shares.Length).IsEqualTo(totalShares);

         for (var i = 0; i < shares.Length; i++)
         {
            var inspected = ShamirSecretSharing.InspectShare(shares[i].AsSpan());
            await Assert.That(inspected.IsSuccess).IsTrue();
            await Assert.That(inspected.Success.Index).IsEqualTo((byte)(i + 1));
            await Assert.That(inspected.Success.Threshold).IsEqualTo((byte)threshold);
            await Assert.That(inspected.Success.TotalShares).IsEqualTo((byte)totalShares);
            await Assert.That(inspected.Success.SecretLength).IsEqualTo(secretLength);
         }

         var firstSubset = shares.Take(threshold).ToArray();
         using var reconstructedFirst = ShamirSecretSharing.Combine(firstSubset).Success!;
         await Assert.That(reconstructedFirst.FixedTimeEquals(secret)).IsTrue();

         var lastSubset = shares.Skip(totalShares - threshold).ToArray();
         using var reconstructedLast = ShamirSecretSharing.Combine(lastSubset).Success!;
         await Assert.That(reconstructedLast.FixedTimeEquals(secret)).IsTrue();

         var reversedSubset = shares.Reverse().Take(threshold).ToArray();
         using var reconstructedReversed = ShamirSecretSharing.Combine(reversedSubset).Success!;
         await Assert.That(reconstructedReversed.FixedTimeEquals(secret)).IsTrue();

         using var reconstructedAll = ShamirSecretSharing.Combine(shares).Success!;
         await Assert.That(reconstructedAll.FixedTimeEquals(secret)).IsTrue();

         if (threshold > 2)
         {
            var tooFew = ShamirSecretSharing.Combine(shares.Take(threshold - 1).ToArray());
            await Assert.That(tooFew.Failed).IsTrue();
            await Assert.That(tooFew.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
         }
      }
      finally
      {
         foreach (var share in shares)
         {
            share.Dispose();
         }
      }
   }

   [Test]
   [Arguments(0, 3, 2)]
   [Arguments(32, 3, 1)]
   [Arguments(32, 3, 0)]
   [Arguments(32, 2, 3)]
   [Arguments(32, 256, 3)]
   [Arguments(32, 256, 256)]
   public async Task SplitRejectsInvalidSecretLengthThresholdAndTotalShares(
      int secretLength,
      int totalShares,
      int threshold)
   {
      var secret = new byte[secretLength];
      var result = ShamirSecretSharing.Split(secret, totalShares, threshold);

      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
   }

   [Test]
   [Arguments(0, SecretErrorCode.CorruptedData)]
   [Arguments(4, SecretErrorCode.UnsupportedVersion)]
   [Arguments(5, SecretErrorCode.CorruptedData)]
   [Arguments(6, SecretErrorCode.CorruptedData)]
   [Arguments(7, SecretErrorCode.CorruptedData)]
   [Arguments(11, SecretErrorCode.CorruptedData)]
   [Arguments(15, SecretErrorCode.AuthenticationFailed)]
   [Arguments(40, SecretErrorCode.AuthenticationFailed)]
   [Arguments(82, SecretErrorCode.InvalidUnsealKey)]
   public async Task TamperedShareHeaderPayloadOrChecksumFailsClosed(int byteOffset, SecretErrorCode expectedError)
   {
      var secret = new byte[32];
      RandomNumberGenerator.Fill(secret);
      var shares = ShamirSecretSharing.Split(secret, 5, 3).Success!;

      try
      {
         var mutatedBytes = shares[1].AsSpan().ToArray();

         if (byteOffset == 5)
         {
            mutatedBytes[5] = 0;
         }
         else if (byteOffset == 6)
         {
            mutatedBytes[6] = 1;
         }
         else if (byteOffset == 7)
         {
            mutatedBytes[7] = 2;
         }
         else
         {
            mutatedBytes[byteOffset] ^= 0xFF;
         }

         using var mutatedLease = SecretLease.CopyFrom(mutatedBytes);
         var combine = ShamirSecretSharing.Combine([shares[0], mutatedLease, shares[2]]);

         await Assert.That(combine.Failed).IsTrue();
         await Assert.That(combine.Error.Code).IsEqualTo(expectedError);
      }
      finally
      {
         foreach (var share in shares)
         {
            share.Dispose();
         }
      }
   }

   [Test]
   public async Task CombineRejectsDuplicatesMismatchedSplitSetsNullsAndTruncation()
   {
      var secretA = new byte[32];
      var secretB = new byte[32];
      RandomNumberGenerator.Fill(secretA);
      RandomNumberGenerator.Fill(secretB);

      var setA = ShamirSecretSharing.Split(secretA, 5, 3).Success!;
      var setB = ShamirSecretSharing.Split(secretB, 5, 3).Success!;
      var setDifferentParams = ShamirSecretSharing.Split(secretA, 4, 2).Success!;

      try
      {
         await Assert.That(() => ShamirSecretSharing.Combine(null!)).Throws<ArgumentNullException>();
         await Assert.That(ShamirSecretSharing.Combine([setA[0]]).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
         await Assert.That(ShamirSecretSharing.Combine([null!, setA[1], setA[2]]).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
         await Assert.That(ShamirSecretSharing.Combine([setA[0], null!, setA[2]]).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
         await Assert.That(ShamirSecretSharing.Combine([setA[0], setA[0], setA[2]]).Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
         await Assert.That(ShamirSecretSharing.Combine([setA[0], setB[1], setA[2]]).Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
         await Assert.That(ShamirSecretSharing.Combine([setA[0], setDifferentParams[1], setA[2]]).Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);

         await Assert.That(ShamirSecretSharing.InspectShare([1, 2, 3]).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

         var extended = new byte[setA[0].Length + 1];
         setA[0].AsSpan().CopyTo(extended);
         await Assert.That(ShamirSecretSharing.InspectShare(extended).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
      }
      finally
      {
         foreach (var share in setA)
         {
            share.Dispose();
         }

         foreach (var share in setB)
         {
            share.Dispose();
         }

         foreach (var share in setDifferentParams)
         {
            share.Dispose();
         }
      }
   }

   [Test]
   public async Task SingleShareDoesNotExposeSecretDigestAndIndependentSplitsAreUnlinkable()
   {
      var secret = "operator-passphrase-2026"u8.ToArray();
      var rawDigest = SHA256.HashData(secret);

      var setA = ShamirSecretSharing.Split(secret, 5, 3).Success!;
      var setB = ShamirSecretSharing.Split(secret, 5, 3).Success!;

      try
      {
         var shareA = setA[0].AsSpan().ToArray();
         var shareB = setB[0].AsSpan().ToArray();

         await Assert.That(shareA.AsSpan().IndexOf(rawDigest)).IsEqualTo(-1);
         await Assert.That(shareB.AsSpan().IndexOf(rawDigest)).IsEqualTo(-1);
         await Assert.That(shareA.AsSpan()[^32..].SequenceEqual(shareB.AsSpan()[^32..])).IsFalse();
      }
      finally
      {
         foreach (var share in setA)
         {
            share.Dispose();
         }

         foreach (var share in setB)
         {
            share.Dispose();
         }
      }
   }

   [Test]
   public async Task CombineValidatesExtraSharesBeyondThresholdAndInspectShareRejectsOutOfRangeIndex()
   {
      var secret = new byte[32];
      RandomNumberGenerator.Fill(secret);
      var shares = ShamirSecretSharing.Split(secret, 5, 3).Success!;

      try
      {
         var withTrailingNull = ShamirSecretSharing.Combine([shares[0], shares[1], shares[2], null!]);
         await Assert.That(withTrailingNull.Failed).IsTrue();
         await Assert.That(withTrailingNull.Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);

         var tamperedExtra = shares[3].AsSpan().ToArray();
         tamperedExtra[14] ^= 0x55;
         using var tamperedLease = SecretLease.CopyFrom(tamperedExtra);

         var withTamperedExtra = ShamirSecretSharing.Combine([shares[0], shares[1], shares[2], tamperedLease]);
         await Assert.That(withTamperedExtra.Failed).IsTrue();

         var outOfRangeIndex = shares[0].AsSpan().ToArray();
         outOfRangeIndex[5] = 6;
         var inspected = ShamirSecretSharing.InspectShare(outOfRangeIndex);
         await Assert.That(inspected.Failed).IsTrue();
         await Assert.That(inspected.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
      }
      finally
      {
         foreach (var share in shares)
         {
            share.Dispose();
         }
      }
   }
}
