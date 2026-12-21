using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace Beskar.Secrets.Contracts.Primitives;

/// <summary>
/// Unmanaged, GC-immovable memory buffer allocated via <see cref="NativeMemory"/> and optionally locked
/// into physical RAM using OS page-locking (<c>VirtualLock</c> on Windows, <c>mlock</c> on Unix) to prevent
/// GC relocation copies and swap-file exposure for long-lived cryptographic keys and root secrets.
/// </summary>
[DebuggerDisplay("[REDACTED ({_length} bytes)]")]
[JsonConverter(typeof(PinnedSecretBufferJsonConverter))]
public sealed unsafe class PinnedSecretBuffer : IDisposable
{
   private byte* _pointer;
   private int _length;
   private bool _isOsLocked;
   private int _disposed;

   private PinnedSecretBuffer(byte* pointer, int length, bool isOsLocked)
   {
      _pointer = pointer;
      _length = length;
      _isOsLocked = isOsLocked;
   }

   /// <summary>Gets the length of the unmanaged secret buffer in bytes.</summary>
   public int Length
   {
      get
      {
         ThrowIfDisposed();
         return _length;
      }
   }

   /// <summary>Gets a value indicating whether the OS accepted page-locking (<c>VirtualLock</c>/<c>mlock</c>) for this buffer.</summary>
   public bool IsOsLocked
   {
      get
      {
         ThrowIfDisposed();
         return _isOsLocked;
      }
   }

   /// <summary>Gets a value indicating whether this buffer has been zeroed and freed.</summary>
   public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

   /// <summary>
   /// Allocates an unmanaged buffer matching <paramref name="source"/>, copies its bytes into unmanaged RAM,
   /// and attempts OS memory locking.
   /// </summary>
   public static PinnedSecretBuffer CopyFrom(ReadOnlySpan<byte> source, bool attemptOsLock = true)
   {
      var buffer = Allocate(source.Length, attemptOsLock);

      if (!source.IsEmpty)
      {
         source.CopyTo(buffer.AsMutableSpan());
      }

      return buffer;
   }

   /// <summary>Allocates an unmanaged buffer populated with cryptographically strong random bytes.</summary>
   public static PinnedSecretBuffer CreateRandom(int byteLength, bool attemptOsLock = true)
   {
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(byteLength);

      var buffer = Allocate(byteLength, attemptOsLock);
      RandomNumberGenerator.Fill(buffer.AsMutableSpan());
      return buffer;
   }

   /// <summary>Allocates a zero-initialized unmanaged buffer of <paramref name="length"/> bytes and attempts OS memory locking.</summary>
   public static PinnedSecretBuffer Allocate(int length, bool attemptOsLock = true)
   {
      ArgumentOutOfRangeException.ThrowIfNegative(length);

      if (length == 0)
      {
         return new PinnedSecretBuffer(null, 0, isOsLocked: false);
      }

      var ptr = (byte*)NativeMemory.AllocZeroed((nuint)length);
      var locked = attemptOsLock && TryLockMemory(ptr, (nuint)length);

      return new PinnedSecretBuffer(ptr, length, locked);
   }

   /// <summary>Returns a read-only span over the unmanaged secret bytes.</summary>
   public ReadOnlySpan<byte> AsSpan()
   {
      ThrowIfDisposed();
      return _pointer == null ? [] : new ReadOnlySpan<byte>(_pointer, _length);
   }

   /// <summary>Returns a mutable span over the unmanaged secret bytes.</summary>
   public Span<byte> AsMutableSpan()
   {
      ThrowIfDisposed();
      return _pointer == null ? [] : new Span<byte>(_pointer, _length);
   }

   /// <summary>Performs a constant-time equality check against another byte span.</summary>
   public bool FixedTimeEquals(ReadOnlySpan<byte> other)
   {
      ThrowIfDisposed();
      return CryptographicOperations.FixedTimeEquals(AsSpan(), other);
   }

   /// <inheritdoc />
   public override string ToString() => "[REDACTED]";

   /// <summary>Zeroes the unmanaged bytes, unlocks the OS page(s), and frees the native allocation.</summary>
   public void Dispose()
   {
      ReleaseNative();
      GC.SuppressFinalize(this);
   }

   /// <summary>Finalizer ensuring unmanaged secret memory is zeroed and freed even if not deterministically disposed.</summary>
   ~PinnedSecretBuffer()
   {
      ReleaseNative();
   }

   private void ReleaseNative()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      var ptr = _pointer;
      var len = _length;
      var wasLocked = _isOsLocked;

      _pointer = null;
      _length = 0;
      _isOsLocked = false;

      if (ptr != null)
      {
         CryptographicOperations.ZeroMemory(new Span<byte>(ptr, len));

         if (wasLocked)
         {
            TryUnlockMemory(ptr, (nuint)len);
         }

         NativeMemory.Free(ptr);
      }
   }

   private void ThrowIfDisposed()
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         throw new ObjectDisposedException(nameof(PinnedSecretBuffer));
      }
   }

   private static bool TryLockMemory(void* address, nuint size)
   {
      try
      {
         if (OperatingSystem.IsWindows())
         {
            return VirtualLock(address, size);
         }

         if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
         {
            return Mlock(address, size) == 0;
         }
      }
      catch
      {
         // ignored
      }

      return false;
   }

   private static void TryUnlockMemory(void* address, nuint size)
   {
      try
      {
         if (OperatingSystem.IsWindows())
         {
            _ = VirtualUnlock(address, size);
         }
         else if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
         {
            _ = Munlock(address, size);
         }
      }
      catch
      {
      }
   }

   [DllImport("kernel32.dll", SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern bool VirtualLock(void* lpAddress, nuint dwSize);

   [DllImport("kernel32.dll", SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern bool VirtualUnlock(void* lpAddress, nuint dwSize);

   [DllImport("libc", EntryPoint = "mlock", SetLastError = true)]
   private static extern int Mlock(void* addr, nuint len);

   [DllImport("libc", EntryPoint = "munlock", SetLastError = true)]
   private static extern int Munlock(void* addr, nuint len);
}
