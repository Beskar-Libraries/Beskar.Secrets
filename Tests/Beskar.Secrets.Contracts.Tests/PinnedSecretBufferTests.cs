using System.Text.Json;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Contracts.Tests;

public sealed class PinnedSecretBufferTests
{
   [Test]
   public async Task NativeBufferSupportsRandomCopyFixedTimeEqualsAndFailsJson()
   {
      using var original = PinnedSecretBuffer.CreateRandom(32, attemptOsLock: true);
      using var copy = PinnedSecretBuffer.CopyFrom(original.AsSpan(), attemptOsLock: false);

      await Assert.That(original.Length).IsEqualTo(32);
      await Assert.That(original.FixedTimeEquals(copy.AsSpan())).IsTrue();
      await Assert.That(original.ToString()).IsEqualTo("[REDACTED]");
      await Assert.That(() => JsonSerializer.Serialize(original)).Throws<JsonException>();
      await Assert.That(() => JsonSerializer.Deserialize<PinnedSecretBuffer>("\"abc\"")).Throws<JsonException>();
   }

   [Test]
   public async Task DisposeIsIdempotentAndBlocksSubsequentAccess()
   {
      var buffer = PinnedSecretBuffer.CopyFrom("sensitive-native-material"u8, attemptOsLock: false);

      buffer.Dispose();
      buffer.Dispose();

      await Assert.That(buffer.IsDisposed).IsTrue();
      await Assert.That(() => buffer.Length).Throws<ObjectDisposedException>();
   }
}
