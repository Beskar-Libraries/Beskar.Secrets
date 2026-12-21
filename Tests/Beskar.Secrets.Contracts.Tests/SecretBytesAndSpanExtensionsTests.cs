using System.Buffers.Text;
using Beskar.Secrets.Contracts.Primitives;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Contracts.Tests;

public sealed class SecretBytesAndSpanExtensionsTests
{
   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(16)]
   [Arguments(32)]
   [Arguments(64)]
   public async Task SecretBytesExposesLengthRedactsToStringAndComparesInFixedTime(int length)
   {
      var data = new byte[length];

      for (var i = 0; i < length; i++)
      {
         data[i] = (byte)(i * 13 + 5);
      }

      var sameCopy = data.ToArray();
      var view = new SecretBytes(data);
      var sameView = new SecretBytes(sameCopy);

      var actualLength = view.Length;
      var actualEmpty = view.IsEmpty;
      var actualString = view.ToString();
      var equalsSpan = view.FixedTimeEquals(sameCopy);
      var equalsView = view.FixedTimeEquals(sameView);
      var rawMatches = view.DangerousGetSpan().SequenceEqual(data);

      await Assert.That(actualLength).IsEqualTo(length);
      await Assert.That(actualEmpty).IsEqualTo(length == 0);
      await Assert.That(actualString).IsEqualTo("[REDACTED]");
      await Assert.That(equalsSpan).IsTrue();
      await Assert.That(equalsView).IsTrue();
      await Assert.That(rawMatches).IsTrue();

      if (length > 0)
      {
         sameCopy[length - 1] ^= 0x01;
         var equalsMutated = new SecretBytes(data).FixedTimeEquals(sameCopy);
         var equalsMutatedView = new SecretBytes(data).FixedTimeEquals(new SecretBytes(sameCopy));

         await Assert.That(equalsMutated).IsFalse();
         await Assert.That(equalsMutatedView).IsFalse();
      }
   }

   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(2)]
   [Arguments(3)]
   [Arguments(4)]
   [Arguments(5)]
   [Arguments(6)]
   [Arguments(7)]
   public async Task SpanFixedTimeEqualsDetectsEverySingleBitPositionFlip(int bitIndex)
   {
      var left = new byte[32];

      for (var i = 0; i < left.Length; i++)
      {
         left[i] = (byte)(i * 7 + 9);
      }

      var right = left.ToArray();
      right[17] ^= (byte)(1 << bitIndex);

      var equalSelf = ((ReadOnlySpan<byte>)left).FixedTimeEquals(left);
      var equalFlipped = ((ReadOnlySpan<byte>)left).FixedTimeEquals(right);
      var equalShorter = ((ReadOnlySpan<byte>)left).FixedTimeEquals(left.AsSpan(0, 31));

      await Assert.That(equalSelf).IsTrue();
      await Assert.That(equalFlipped).IsFalse();
      await Assert.That(equalShorter).IsFalse();
   }

   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(2)]
   [Arguments(3)]
   [Arguments(4)]
   [Arguments(15)]
   [Arguments(16)]
   [Arguments(32)]
   [Arguments(33)]
   [Arguments(64)]
   public async Task ToBase64UrlStringEncodesWithoutPaddingAndRoundtripsCleanly(int length)
   {
      var payload = new byte[length];

      for (var i = 0; i < length; i++)
      {
         payload[i] = (byte)(255 - (i * 11 & 0xFF));
      }

      var encoded = ((ReadOnlySpan<byte>)payload).ToBase64UrlString();

      await Assert.That(encoded.Contains('+', StringComparison.Ordinal)).IsFalse();
      await Assert.That(encoded.Contains('/', StringComparison.Ordinal)).IsFalse();
      await Assert.That(encoded.Contains('=', StringComparison.Ordinal)).IsFalse();

      var decoded = Base64Url.DecodeFromChars(encoded);
      await Assert.That(decoded.SequenceEqual(payload)).IsTrue();
   }

   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(15)]
   [Arguments(16)]
   [Arguments(32)]
   [Arguments(64)]
   [Arguments(1024)]
   public async Task ZeroSecretClearsEveryByteInSpan(int length)
   {
      var buffer = new byte[length];
      Array.Fill(buffer, (byte)0xEF);

      buffer.AsSpan().ZeroSecret();

      for (var i = 0; i < buffer.Length; i++)
      {
         await Assert.That(buffer[i]).IsEqualTo((byte)0);
      }
   }
}
