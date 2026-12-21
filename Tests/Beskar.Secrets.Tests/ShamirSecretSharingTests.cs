using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;

namespace Beskar.Secrets.Tests;

public sealed class ShamirSecretSharingTests
{
   [Test]
   public async Task SplitAndCombineReconstructExactSecretAndRejectDuplicatesOrInsufficientShares()
   {
      using var original = SecretLease.CreateRandom(32);
      var split = ShamirSecretSharing.Split(original.AsSpan(), totalShares: 5, threshold: 3);
      await Assert.That(split.IsSuccess).IsTrue();

      var shares = split.Success!;

      try
      {
         using var combinedA = ShamirSecretSharing.Combine([shares[0], shares[2], shares[4]]).Success!;
         using var combinedB = ShamirSecretSharing.Combine([shares[1], shares[3], shares[4]]).Success!;

         await Assert.That(combinedA.FixedTimeEquals(original)).IsTrue();
         await Assert.That(combinedB.FixedTimeEquals(original)).IsTrue();

         var insufficient = ShamirSecretSharing.Combine([shares[0], shares[1]]);
         await Assert.That(insufficient.Failed).IsTrue();
         await Assert.That(insufficient.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);

         var duplicate = ShamirSecretSharing.Combine([shares[0], shares[0], shares[2]]);
         await Assert.That(duplicate.Failed).IsTrue();
         await Assert.That(duplicate.Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      }
      finally
      {
         for (var i = 0; i < shares.Length; i++)
         {
            shares[i].Dispose();
         }
      }
   }
}
