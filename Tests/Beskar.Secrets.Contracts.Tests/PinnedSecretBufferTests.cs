using System.Runtime.InteropServices;
using System.Text.Json;
using Beskar.Secrets.Contracts.Primitives;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Contracts.Tests;

public sealed class PinnedSecretBufferTests
{
   [Test]
   [Arguments(0, true)]
   [Arguments(0, false)]
   [Arguments(1, true)]
   [Arguments(1, false)]
   [Arguments(15, true)]
   [Arguments(16, true)]
   [Arguments(24, true)]
   [Arguments(32, true)]
   [Arguments(32, false)]
   [Arguments(48, true)]
   [Arguments(64, true)]
   [Arguments(128, false)]
   [Arguments(4096, true)]
   public async Task AllocateZeroInitializesUnmanagedMemoryAndAllowsMutation(int length, bool attemptOsLock)
   {
      using var buffer = PinnedSecretBuffer.Allocate(length, attemptOsLock);

      await Assert.That(buffer.Length).IsEqualTo(length);
      await Assert.That(buffer.IsDisposed).IsFalse();
      await Assert.That(buffer.ToString()).IsEqualTo("[REDACTED]");

      if (length == 0 || !attemptOsLock)
      {
         await Assert.That(buffer.IsOsLocked).IsFalse();
      }

      var snapshot = buffer.AsSpan().ToArray();

      for (var i = 0; i < snapshot.Length; i++)
      {
         await Assert.That(snapshot[i]).IsEqualTo((byte)0);
      }

      if (length > 0)
      {
         buffer.AsMutableSpan()[0] = 0x5A;

         if (length > 1)
         {
            buffer.AsMutableSpan()[length - 1] = 0xC3;
            await Assert.That(buffer.AsSpan()[0]).IsEqualTo((byte)0x5A);
            await Assert.That(buffer.AsSpan()[length - 1]).IsEqualTo((byte)0xC3);
         }
         else
         {
            await Assert.That(buffer.AsSpan()[0]).IsEqualTo((byte)0x5A);
         }
      }
   }

   [Test]
   [Arguments(-1)]
   [Arguments(-16)]
   [Arguments(int.MinValue)]
   public async Task AllocateRejectsNegativeLengths(int negativeLength)
   {
      await Assert.That(() => PinnedSecretBuffer.Allocate(negativeLength)).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   [Arguments(1)]
   [Arguments(16)]
   [Arguments(24)]
   [Arguments(32)]
   [Arguments(48)]
   [Arguments(64)]
   [Arguments(128)]
   public async Task CreateRandomProducesExpectedLengthAndIndependentBytes(int length)
   {
      using var first = PinnedSecretBuffer.CreateRandom(length);
      using var second = PinnedSecretBuffer.CreateRandom(length);

      await Assert.That(first.Length).IsEqualTo(length);
      await Assert.That(second.Length).IsEqualTo(length);

      if (length >= 16)
      {
         await Assert.That(first.FixedTimeEquals(second.AsSpan())).IsFalse();
      }
   }

   [Test]
   [Arguments(0)]
   [Arguments(-1)]
   [Arguments(-64)]
   public async Task CreateRandomRejectsNonPositiveLengths(int invalidLength)
   {
      await Assert.That(() => PinnedSecretBuffer.CreateRandom(invalidLength)).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(16)]
   [Arguments(32)]
   [Arguments(64)]
   [Arguments(512)]
   public async Task CopyFromIsolatesUnmanagedMemoryFromSourceMutations(int length)
   {
      var source = new byte[length];

      for (var i = 0; i < length; i++)
      {
         source[i] = (byte)((i * 19 + 7) & 0xFF);
      }

      var expected = source.ToArray();
      using var buffer = PinnedSecretBuffer.CopyFrom(source);

      if (length > 0)
      {
         source[0] ^= 0xFF;
      }

      await Assert.That(buffer.FixedTimeEquals(expected)).IsTrue();
   }

   [Test]
   [Arguments(0, 0x01)]
   [Arguments(0, 0x80)]
   [Arguments(15, 0x08)]
   [Arguments(31, 0x01)]
   [Arguments(31, 0x80)]
   public async Task FixedTimeEqualsDetectsSingleBitFlipAtAnyOffset(int offset, byte mask)
   {
      var key = new byte[32];

      for (var i = 0; i < key.Length; i++)
      {
         key[i] = (byte)(i + 3);
      }

      var tampered = key.ToArray();
      tampered[offset] ^= mask;

      using var buffer = PinnedSecretBuffer.CopyFrom(key);

      await Assert.That(buffer.FixedTimeEquals(key)).IsTrue();
      await Assert.That(buffer.FixedTimeEquals(tampered)).IsFalse();
      await Assert.That(buffer.FixedTimeEquals(key.AsSpan(0, 31))).IsFalse();
   }

   [Test]
   public async Task JsonSerializationFailsClosedAndDisposeBlocksAllMembers()
   {
      var buffer = PinnedSecretBuffer.CreateRandom(32);

      await Assert.That(() => JsonSerializer.Serialize(buffer)).Throws<JsonException>();
      await Assert.That(() => JsonSerializer.Deserialize<PinnedSecretBuffer>("\"raw\"")).Throws<JsonException>();

      buffer.Dispose();
      buffer.Dispose();

      await Assert.That(buffer.IsDisposed).IsTrue();
      await Assert.That(() => _ = buffer.Length).Throws<ObjectDisposedException>();
      await Assert.That(() => _ = buffer.IsOsLocked).Throws<ObjectDisposedException>();
      await Assert.That(() => _ = buffer.AsSpan().Length).Throws<ObjectDisposedException>();
      await Assert.That(() => _ = buffer.AsMutableSpan().Length).Throws<ObjectDisposedException>();
      await Assert.That(() => buffer.FixedTimeEquals([1, 2, 3])).Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task DisposingCoLocatedBufferPreservesOsPageLockForRemainingBuffers()
   {
      if (!OperatingSystem.IsWindows())
      {
         return;
      }

      var pageSize = (nuint)Environment.SystemPageSize;
      var held = new List<PinnedSecretBuffer>();
      PinnedSecretBuffer? first = null;
      PinnedSecretBuffer? second = null;

      try
      {
         var byPage = new Dictionary<nuint, PinnedSecretBuffer>();

         for (var i = 0; i < 64; i++)
         {
            var candidate = PinnedSecretBuffer.CreateRandom(32, attemptOsLock: true);
            held.Add(candidate);

            if (!candidate.IsOsLocked)
            {
               return;
            }

            var page = GetBufferPageAddress(candidate, pageSize);

            if (byPage.TryGetValue(page, out var existing))
            {
               first = existing;
               second = candidate;
               break;
            }

            byPage[page] = candidate;
         }

         await Assert.That(first).IsNotNull();
         await Assert.That(second).IsNotNull();

         first!.Dispose();

         var stillLocked = ProbeAndRestoreWindowsPageLock(second!);
         await Assert.That(stillLocked).IsTrue();
      }
      finally
      {
         for (var i = 0; i < held.Count; i++)
         {
            held[i].Dispose();
         }
      }
   }

   [Test]
   public async Task UseSpanUseMutableSpanAndTryCopyToSynchronizeAccessAndFailAfterDispose()
   {
      using var buffer = PinnedSecretBuffer.Allocate(16, attemptOsLock: false);

      buffer.UseMutableSpan((byte)0x3C, static (span, fill) => span.Fill(fill));

      var copied = new byte[16];
      var readCount = 0;
      buffer.UseSpan(copied, (span, dest) =>
      {
         span.CopyTo(dest);
         readCount = span.Length;
      });

      await Assert.That(readCount).IsEqualTo(16);
      await Assert.That(copied.All(static b => b == 0x3C)).IsTrue();

      var small = new byte[4];
      await Assert.That(buffer.TryCopyTo(small, out var smallWritten)).IsFalse();
      await Assert.That(smallWritten).IsEqualTo(0);

      var exact = new byte[16];
      await Assert.That(buffer.TryCopyTo(exact, out var exactWritten)).IsTrue();
      await Assert.That(exactWritten).IsEqualTo(16);
      await Assert.That(exact.SequenceEqual(copied)).IsTrue();

      buffer.Dispose();
      await Assert.That(() => buffer.UseSpan(0, static (_, _) => { })).Throws<ObjectDisposedException>();
      await Assert.That(() => buffer.UseMutableSpan(0, static (_, _) => { })).Throws<ObjectDisposedException>();
      await Assert.That(() => buffer.TryCopyTo(exact, out _)).Throws<ObjectDisposedException>();
   }

   private static unsafe nuint GetBufferPageAddress(PinnedSecretBuffer buffer, nuint pageSize)
   {
      fixed (byte* ptr = buffer.AsSpan())
      {
         return (nuint)ptr & ~(pageSize - 1);
      }
   }

   private static unsafe bool ProbeAndRestoreWindowsPageLock(PinnedSecretBuffer buffer)
   {
      fixed (byte* ptr = buffer.AsSpan())
      {
         var unlocked = VirtualUnlock(ptr, (nuint)buffer.Length);

         if (unlocked)
         {
            _ = VirtualLock(ptr, (nuint)buffer.Length);
         }

         return unlocked;
      }
   }

   [DllImport("kernel32.dll", SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern unsafe bool VirtualLock(void* lpAddress, nuint dwSize);

   [DllImport("kernel32.dll", SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern unsafe bool VirtualUnlock(void* lpAddress, nuint dwSize);
}
