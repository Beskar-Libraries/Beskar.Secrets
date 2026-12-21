using System.Text.Json;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Contracts.Tests;

public sealed class SecretLeaseTests
{
   [Test]
   public async Task CopyFromFromUtf8CloneAndTryCopyToWorkAsExpected()
   {
      using var lease = SecretLease.FromUtf8("super-secret-value");
      using var cloned = lease.Clone();

      var dest = new byte[lease.Length];
      var copied = lease.TryCopyTo(dest, out var written);

      var tooSmall = new byte[2];
      var smallResult = lease.TryCopyTo(tooSmall, out var smallWritten);
      var bytesEqual = lease.AsSecretBytes().FixedTimeEquals(dest);

      await Assert.That(copied).IsTrue();
      await Assert.That(written).IsEqualTo(lease.Length);
      await Assert.That(smallResult).IsFalse();
      await Assert.That(smallWritten).IsEqualTo(0);
      await Assert.That(lease.FixedTimeEquals(dest)).IsTrue();
      await Assert.That(lease.FixedTimeEquals(cloned)).IsTrue();
      await Assert.That(bytesEqual).IsTrue();
      await Assert.That(lease.ExposeUtf8String()).IsEqualTo("super-secret-value");
   }

   [Test]
   public async Task ToStringRedactsJsonSerializationFailsClosedAndDisposeZeroes()
   {
      var lease = SecretLease.CreateRandom(32);

      await Assert.That(lease.ToString()).IsEqualTo("[REDACTED]");
      await Assert.That(lease.AsSecretBytes().ToString()).IsEqualTo("[REDACTED]");
      await Assert.That(() => JsonSerializer.Serialize(lease)).Throws<JsonException>();
      await Assert.That(() => JsonSerializer.Deserialize<SecretLease>("\"abc\"")).Throws<JsonException>();

      lease.Dispose();
      lease.Dispose();

      await Assert.That(lease.IsDisposed).IsTrue();
      await Assert.That(() => lease.Length).Throws<ObjectDisposedException>();
      await Assert.That(() => lease.ExposeUtf8String()).Throws<ObjectDisposedException>();
   }
}
