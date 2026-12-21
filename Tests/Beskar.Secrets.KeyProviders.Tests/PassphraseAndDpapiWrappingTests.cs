using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.KeyProviders.Enums;
using Beskar.Secrets.KeyProviders.Providers;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.KeyProviders.Tests;

public sealed class PassphraseAndDpapiWrappingTests
{
   [Test]
   [MatrixDataSource]
   public async Task PassphraseWrapperRoundtripsAcrossKeyLengthsAndPassphrases(
      [Matrix(1, 16, 24, 32, 48, 64, 128)] int keyLength,
      [Matrix("short-pass", "unicode-пароль-🔑", "very-long-passphrase-exceeding-256-byte-stackalloc-threshold-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789")] string passphrase)
   {
      using var wrapper = new PassphraseKeyWrappingProvider(passphrase, iterations: 1_000);
      using var wrongWrapper = new PassphraseKeyWrappingProvider(passphrase + "!", iterations: 1_000);

      var key = new byte[keyLength];
      RandomNumberGenerator.Fill(key);

      var wrappedA = (await wrapper.WrapKeyAsync(key)).Success!;
      var wrappedB = (await wrapper.WrapKeyAsync(key)).Success!;
      await Assert.That(wrappedA.SequenceEqual(wrappedB)).IsFalse();

      using var unwrapped = (await wrapper.UnwrapKeyAsync(wrappedA)).Success!;
      await Assert.That(unwrapped.FixedTimeEquals(key)).IsTrue();

      var wrong = await wrongWrapper.UnwrapKeyAsync(wrappedA);
      await Assert.That(wrong.Failed).IsTrue();
      await Assert.That(wrong.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
   }

   [Test]
   [Arguments(0)]
   [Arguments(-1)]
   [Arguments(999)]
   [Arguments(10_000_001)]
   [Arguments(int.MaxValue)]
   public async Task PassphraseWrapperConstructorEnforcesIterationBounds(int invalidIterations)
   {
      await Assert.That(() => new PassphraseKeyWrappingProvider("valid-pass", invalidIterations)).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   [Arguments(0, SecretErrorCode.CorruptedData)]
   [Arguments(4, SecretErrorCode.CorruptedData)]
   [Arguments(9, SecretErrorCode.InvalidUnsealKey)]
   [Arguments(41, SecretErrorCode.InvalidUnsealKey)]
   [Arguments(53, SecretErrorCode.InvalidUnsealKey)]
   [Arguments(69, SecretErrorCode.CorruptedData)]
   [Arguments(73, SecretErrorCode.InvalidUnsealKey)]
   [Arguments(104, SecretErrorCode.InvalidUnsealKey)]
   public async Task PassphraseWrapperDetectsTamperingAtEveryWireOffset(int offset, SecretErrorCode expectedError)
   {
      using var wrapper = new PassphraseKeyWrappingProvider("strong-pass", iterations: 1_000);
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);

      var wrapped = (await wrapper.WrapKeyAsync(key)).Success!;
      var tampered = wrapped.ToArray();
      tampered[offset] ^= 0xFF;

      var result = await wrapper.UnwrapKeyAsync(tampered);
      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(expectedError);
   }

   [Test]
   [Arguments(0)]
   [Arguments(999)]
   [Arguments(10_000_001)]
   [Arguments(int.MaxValue)]
   [Arguments(-5)]
   public async Task PassphraseWrapperRejectsMaliciousIterationCountsWithoutRunningKdf(int forgedIterations)
   {
      using var wrapper = new PassphraseKeyWrappingProvider("strong-pass", iterations: 1_000);
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);

      var wrapped = (await wrapper.WrapKeyAsync(key)).Success!;
      var forged = wrapped.ToArray();
      BinaryPrimitives.WriteInt32BigEndian(forged.AsSpan(5, 4), forgedIterations);

      var result = await wrapper.UnwrapKeyAsync(forged);
      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
   }

   [Test]
   public async Task PassphraseWrapperValidatesEmptyInputsTruncationAndDisposal()
   {
      await Assert.That(() => new PassphraseKeyWrappingProvider("", 1_000)).Throws<ArgumentException>();

      using var wrapper = new PassphraseKeyWrappingProvider("pass", iterations: 1_000);
      await Assert.That((await wrapper.WrapKeyAsync(ReadOnlyMemory<byte>.Empty)).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That((await wrapper.UnwrapKeyAsync(new byte[10])).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var wrapped = (await wrapper.WrapKeyAsync(new byte[32])).Success!;
      byte[] extended = [.. wrapped, 0x01];
      await Assert.That((await wrapper.UnwrapKeyAsync(extended)).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      wrapper.Dispose();
      wrapper.Dispose();
      await Assert.That(async () => await wrapper.WrapKeyAsync(new byte[32])).Throws<ObjectDisposedException>();
      await Assert.That(async () => await wrapper.UnwrapKeyAsync(wrapped)).Throws<ObjectDisposedException>();
   }

   [Test]
   [MatrixDataSource]
   public async Task WindowsDpapiWrapperRoundtripsAndEnforcesEntropyAcrossKeyLengths(
      [Matrix(1, 16, 24, 32, 48, 64)] int keyLength,
      [Matrix("", "beskar-entropy-v1", "unicode-entropy-🔑")] string entropyText)
   {
      if (!OperatingSystem.IsWindows())
      {
         return;
      }

      var entropy = Encoding.UTF8.GetBytes(entropyText);
      using var wrapper = new WindowsDpapiKeyWrappingProvider(DpapiScope.CurrentUser, entropy);
      using var wrongEntropy = new WindowsDpapiKeyWrappingProvider(DpapiScope.CurrentUser, "different-entropy"u8);

      var key = new byte[keyLength];
      RandomNumberGenerator.Fill(key);

      var wrapped = (await wrapper.WrapKeyAsync(key)).Success!;
      using var unwrapped = (await wrapper.UnwrapKeyAsync(wrapped)).Success!;
      await Assert.That(unwrapped.FixedTimeEquals(key)).IsTrue();

      await Assert.That((await wrongEntropy.UnwrapKeyAsync(wrapped)).Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);

      var tampered = wrapped.ToArray();
      tampered[^1] ^= 0xFF;
      await Assert.That((await wrapper.UnwrapKeyAsync(tampered)).Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
   }

   [Test]
   public async Task WindowsDpapiWrapperValidatesScopeEmptyInputsAndDisposal()
   {
      await Assert.That(DpapiScope.CurrentUser.IsFastDefined()).IsTrue();
      await Assert.That(DpapiScope.LocalMachine.IsFastDefined()).IsTrue();
      await Assert.That(((DpapiScope)99).IsFastDefined()).IsFalse();
      await Assert.That(() => new WindowsDpapiKeyWrappingProvider((DpapiScope)99)).Throws<ArgumentOutOfRangeException>();

      if (!OperatingSystem.IsWindows())
      {
         return;
      }

      using var wrapper = new WindowsDpapiKeyWrappingProvider(DpapiScope.CurrentUser);
      await Assert.That((await wrapper.WrapKeyAsync(ReadOnlyMemory<byte>.Empty)).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That((await wrapper.UnwrapKeyAsync(ReadOnlyMemory<byte>.Empty)).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);

      wrapper.Dispose();
      wrapper.Dispose();
      await Assert.That(async () => await wrapper.WrapKeyAsync(new byte[32])).Throws<ObjectDisposedException>();
      await Assert.That(async () => await wrapper.UnwrapKeyAsync(new byte[32])).Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task WindowsDpapiWrapperPreventsCrossScopeUnwrapBetweenLocalMachineAndCurrentUser()
   {
      if (!OperatingSystem.IsWindows())
      {
         return;
      }

      using var machineWrapper = new WindowsDpapiKeyWrappingProvider(DpapiScope.LocalMachine);
      using var userWrapper = new WindowsDpapiKeyWrappingProvider(DpapiScope.CurrentUser);

      var key = new byte[32];
      RandomNumberGenerator.Fill(key);

      var machineBlob = (await machineWrapper.WrapKeyAsync(key)).Success!;
      var crossUnwrap = await userWrapper.UnwrapKeyAsync(machineBlob);

      await Assert.That(crossUnwrap.Failed).IsTrue();
      await Assert.That(crossUnwrap.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);

      using var sameScopeUnwrap = (await machineWrapper.UnwrapKeyAsync(machineBlob)).Success!;
      await Assert.That(sameScopeUnwrap.FixedTimeEquals(key)).IsTrue();
   }

   [Test]
   public async Task PassphraseWrapperEnforcesCustomMaxAcceptedUnwrapIterations()
   {
      using var highCostWrapper = new PassphraseKeyWrappingProvider("strong-pass", iterations: 5_000);
      using var cappedUnwrapper = new PassphraseKeyWrappingProvider("strong-pass", iterations: 1_000, maxAcceptedUnwrapIterations: 2_000);

      var key = new byte[32];
      RandomNumberGenerator.Fill(key);

      var wrapped = (await highCostWrapper.WrapKeyAsync(key)).Success!;
      var result = await cappedUnwrapper.UnwrapKeyAsync(wrapped);

      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
   }
}
