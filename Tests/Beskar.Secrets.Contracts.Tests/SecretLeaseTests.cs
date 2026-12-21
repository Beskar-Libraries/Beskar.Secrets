using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Beskar.Secrets.Contracts.Primitives;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Contracts.Tests;

public sealed class SecretLeaseTests
{
   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(2)]
   [Arguments(15)]
   [Arguments(16)]
   [Arguments(31)]
   [Arguments(32)]
   [Arguments(63)]
   [Arguments(64)]
   [Arguments(127)]
   [Arguments(128)]
   [Arguments(1024)]
   [Arguments(4096)]
   public async Task CopyFromCloneAndTryCopyToPreserveExactBytesAcrossLengths(int length)
   {
      var source = new byte[length];

      for (var i = 0; i < length; i++)
      {
         source[i] = (byte)((i * 37 + 11) & 0xFF);
      }

      using var lease = SecretLease.CopyFrom(source);
      using var clone = lease.Clone();

      await Assert.That(lease.Length).IsEqualTo(length);
      await Assert.That(lease.IsDisposed).IsFalse();
      await Assert.That(lease.AsSpan().SequenceEqual(source)).IsTrue();
      await Assert.That(lease.AsMemory().Span.SequenceEqual(source)).IsTrue();
      await Assert.That(lease.AsSecretBytes().FixedTimeEquals(source)).IsTrue();
      await Assert.That(lease.FixedTimeEquals(source)).IsTrue();
      await Assert.That(lease.FixedTimeEquals(clone)).IsTrue();

      var exactDest = new byte[length];
      var copiedExact = lease.TryCopyTo(exactDest, out var writtenExact);
      await Assert.That(copiedExact).IsTrue();
      await Assert.That(writtenExact).IsEqualTo(length);
      await Assert.That(exactDest.SequenceEqual(source)).IsTrue();

      var oversizedDest = new byte[length + 8];
      var copiedLarge = lease.TryCopyTo(oversizedDest, out var writtenLarge);
      await Assert.That(copiedLarge).IsTrue();
      await Assert.That(writtenLarge).IsEqualTo(length);
      await Assert.That(oversizedDest.AsSpan(0, length).SequenceEqual(source)).IsTrue();

      if (length > 0)
      {
         source[0] ^= 0xFF;
         await Assert.That(lease.AsSpan()[0]).IsNotEqualTo(source[0]);
      }
   }

   [Test]
   [Arguments("")]
   [Arguments("a")]
   [Arguments("   ")]
   [Arguments("s3cr3t-token-value")]
   [Arguments("prefix\0embedded-nul")]
   [Arguments("unicode-日本語-ключ-🔐🔑")]
   public async Task FromUtf8AndExposeUtf8StringRoundtripExactContent(string value)
   {
      using var lease = SecretLease.FromUtf8(value);
      var expectedBytes = Encoding.UTF8.GetBytes(value);

      await Assert.That(lease.Length).IsEqualTo(expectedBytes.Length);
      await Assert.That(lease.AsSpan().SequenceEqual(expectedBytes)).IsTrue();
      await Assert.That(lease.ExposeUtf8String()).IsEqualTo(value);
      await Assert.That(lease.ToString()).IsEqualTo("[REDACTED]");
   }

   [Test]
   [Arguments(1)]
   [Arguments(16)]
   [Arguments(24)]
   [Arguments(32)]
   [Arguments(48)]
   [Arguments(64)]
   [Arguments(128)]
   public async Task CreateRandomProducesExpectedLengthAndIndependentEntropy(int length)
   {
      using var first = SecretLease.CreateRandom(length);
      using var second = SecretLease.CreateRandom(length);

      await Assert.That(first.Length).IsEqualTo(length);
      await Assert.That(second.Length).IsEqualTo(length);

      if (length >= 16)
      {
         await Assert.That(first.FixedTimeEquals(second)).IsFalse();
      }
   }

   [Test]
   [Arguments(0)]
   [Arguments(-1)]
   [Arguments(-32)]
   [Arguments(int.MinValue)]
   public async Task CreateRandomRejectsNonPositiveLengths(int invalidLength)
   {
      await Assert.That(() => SecretLease.CreateRandom(invalidLength)).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   [Arguments(1, 0)]
   [Arguments(16, 15)]
   [Arguments(32, 0)]
   [Arguments(32, 31)]
   [Arguments(64, 10)]
   public async Task TryCopyToReturnsFalseAndLeavesDestinationUntouchedWhenTooSmall(int secretLength, int destLength)
   {
      using var lease = SecretLease.CreateRandom(secretLength);
      var destination = new byte[destLength];
      Array.Fill(destination, (byte)0xA5);

      var ok = lease.TryCopyTo(destination, out var written);

      await Assert.That(ok).IsFalse();
      await Assert.That(written).IsEqualTo(0);

      for (var i = 0; i < destination.Length; i++)
      {
         await Assert.That(destination[i]).IsEqualTo((byte)0xA5);
      }
   }

   [Test]
   [Arguments(0, 0x01)]
   [Arguments(0, 0x80)]
   [Arguments(15, 0x04)]
   [Arguments(16, 0x10)]
   [Arguments(31, 0x01)]
   [Arguments(31, 0x80)]
   public async Task FixedTimeEqualsDetectsSingleBitDifferencesAtAnyOffset(int offset, byte bitMask)
   {
      var baseline = new byte[32];

      for (var i = 0; i < baseline.Length; i++)
      {
         baseline[i] = (byte)(i + 1);
      }

      var mutated = baseline.ToArray();
      mutated[offset] ^= bitMask;

      using var lease = SecretLease.CopyFrom(baseline);
      using var mutatedLease = SecretLease.CopyFrom(mutated);

      await Assert.That(lease.FixedTimeEquals(baseline)).IsTrue();
      await Assert.That(lease.FixedTimeEquals(mutated)).IsFalse();
      await Assert.That(lease.FixedTimeEquals(mutatedLease)).IsFalse();
      await Assert.That(lease.FixedTimeEquals(baseline.AsSpan(0, 31))).IsFalse();
      await Assert.That(() => lease.FixedTimeEquals((SecretLease)null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task JsonSerializationFailsClosedAndDisposalBlocksAllOperations()
   {
      var lease = SecretLease.FromUtf8("super-secret-value");

      await Assert.That(lease.ToString()).IsEqualTo("[REDACTED]");
      await Assert.That(() => JsonSerializer.Serialize(lease)).Throws<JsonException>();
      await Assert.That(() => JsonSerializer.Deserialize<SecretLease>("\"value\"")).Throws<JsonException>();

      lease.Dispose();
      lease.Dispose();

      await Assert.That(lease.IsDisposed).IsTrue();
      await Assert.That(() => _ = lease.Length).Throws<ObjectDisposedException>();
      await Assert.That(() => _ = lease.AsSpan().Length).Throws<ObjectDisposedException>();
      await Assert.That(() => _ = lease.AsMemory()).Throws<ObjectDisposedException>();
      await Assert.That(() => _ = lease.AsSecretBytes().Length).Throws<ObjectDisposedException>();
      await Assert.That(() => lease.Clone()).Throws<ObjectDisposedException>();
      await Assert.That(() => lease.ExposeUtf8String()).Throws<ObjectDisposedException>();
      await Assert.That(() => lease.TryCopyTo(new byte[32], out _)).Throws<ObjectDisposedException>();
      await Assert.That(() => lease.FixedTimeEquals([1, 2, 3])).Throws<ObjectDisposedException>();

      using var other = SecretLease.FromUtf8("other");
      await Assert.That(() => lease.FixedTimeEquals(other)).Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task UndisposedSecretLeaseZeroesBackingMemoryWhenFinalized()
   {
      var backing = CreateUnreferencedLeaseAndCaptureBackingBuffer(out var weakRef);

      for (var i = 0; i < 4 && weakRef.IsAlive; i++)
      {
         GC.Collect();
         GC.WaitForPendingFinalizers();
         GC.Collect();
      }

      await Assert.That(weakRef.IsAlive).IsFalse();
      await Assert.That(backing.Array![backing.Offset]).IsEqualTo((byte)0);
      await Assert.That(backing.Array[backing.Offset + backing.Count - 1]).IsEqualTo((byte)0);
   }

   [Test]
   public async Task UseSpanAndFixedTimeEqualsSynchronizeAccessAndRejectDisposedLeases()
   {
      using var a = SecretLease.FromUtf8("secret-alpha");
      using var b = SecretLease.FromUtf8("secret-alpha");

      var extracted = new byte[a.Length];
      a.UseSpan(extracted, static (span, dest) => span.CopyTo(dest));

      await Assert.That(Encoding.UTF8.GetString(extracted)).IsEqualTo("secret-alpha");
      await Assert.That(a.FixedTimeEquals(a)).IsTrue();
      await Assert.That(a.FixedTimeEquals(b)).IsTrue();
      await Assert.That(b.FixedTimeEquals(a)).IsTrue();

      a.Dispose();
      await Assert.That(() => a.UseSpan(0, static (_, _) => { })).Throws<ObjectDisposedException>();
      await Assert.That(() => a.FixedTimeEquals(b)).Throws<ObjectDisposedException>();
      await Assert.That(() => b.FixedTimeEquals(a)).Throws<ObjectDisposedException>();
   }

   [MethodImpl(MethodImplOptions.NoInlining)]
   private static ArraySegment<byte> CreateUnreferencedLeaseAndCaptureBackingBuffer(out WeakReference weakRef)
   {
      var payload = new byte[131_072];
      Array.Fill(payload, (byte)0x5A);

      var lease = SecretLease.CopyFrom(payload);
      weakRef = new WeakReference(lease);

      if (!MemoryMarshal.TryGetArray(lease.AsMemory(), out var segment))
      {
         throw new InvalidOperationException("Expected array-backed MemoryOwner.");
      }

      return segment;
   }
}
