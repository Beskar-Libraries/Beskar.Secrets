using System.Buffers;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Beskar.Memory.Owners;

namespace Beskar.Secrets.Contracts.Primitives;

/// <summary>
/// Disposable owner of sensitive byte material backed by <see cref="MemoryOwner{T}"/>.
/// Deterministically zeroes memory via <see cref="CryptographicOperations.ZeroMemory"/> on disposal,
/// redacts <see cref="ToString"/>, and fails closed on JSON serialization.
/// </summary>
[DebuggerDisplay("[REDACTED ({_owner.Length} bytes)]")]
[JsonConverter(typeof(SecretLeaseJsonConverter))]
public sealed class SecretLease : IDisposable
{
   private static readonly Lock EqualTieBreakerGate = new();

   private readonly Lock _gate = new();
   private MemoryOwner<byte> _owner;
   private int _disposed;

   private SecretLease(MemoryOwner<byte> owner)
   {
      _owner = owner;
   }

   /// <summary>Ensures leaked secret material is zeroed if a caller fails to dispose this lease.</summary>
   ~SecretLease()
   {
      Dispose(disposing: false);
   }

   /// <summary>Gets the length of the leased secret in bytes.</summary>
   public int Length
   {
      get
      {
         ThrowIfDisposed();
         return _owner.Length;
      }
   }

   /// <summary>Gets a value indicating whether this lease has been disposed and zeroed.</summary>
   public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

   /// <summary>Creates a new <see cref="SecretLease"/> by copying bytes into a pooled buffer.</summary>
   public static SecretLease CopyFrom(ReadOnlySpan<byte> source)
   {
      var owner = new MemoryOwner<byte>(source.Length, clearArray: true);

      if (!source.IsEmpty)
      {
         source.CopyTo(owner.Span);
      }

      return new SecretLease(owner);
   }

   /// <summary>Creates a new <see cref="SecretLease"/> containing the UTF-8 encoding of <paramref name="value"/>.</summary>
   public static SecretLease FromUtf8(ReadOnlySpan<char> value)
   {
      var byteCount = Encoding.UTF8.GetByteCount(value);
      var owner = new MemoryOwner<byte>(byteCount, clearArray: true);

      if (byteCount > 0)
      {
         Encoding.UTF8.GetBytes(value, owner.Span);
      }

      return new SecretLease(owner);
   }

   /// <summary>Creates a new <see cref="SecretLease"/> populated with cryptographically strong random bytes.</summary>
   public static SecretLease CreateRandom(int byteLength)
   {
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(byteLength);

      var owner = new MemoryOwner<byte>(byteLength, clearArray: true);
      RandomNumberGenerator.Fill(owner.Span);
      return new SecretLease(owner);
   }

   /// <summary>
   /// Returns a read-only span over the leased secret bytes.
   /// Callers must ensure this lease is not disposed concurrently while the returned span is in use;
   /// prefer <see cref="UseSpan{TState}"/> or <see cref="TryCopyTo"/> when sharing across threads.
   /// </summary>
   public ReadOnlySpan<byte> AsSpan()
   {
      lock (_gate)
      {
         ThrowIfDisposed();
         return _owner.Span;
      }
   }

   /// <summary>Executes <paramref name="action"/> with a read-only span while holding the disposal gate and rooting this lease against premature GC finalization.</summary>
   public void UseSpan<TState>(TState state, ReadOnlySpanAction<byte, TState> action)
   {
      ArgumentNullException.ThrowIfNull(action);

      lock (_gate)
      {
         ThrowIfDisposed();
         action(_owner.Span, state);
      }

      GC.KeepAlive(this);
   }

   /// <summary>Returns a read-only memory view over the leased secret bytes.</summary>
   public ReadOnlyMemory<byte> AsMemory()
   {
      lock (_gate)
      {
         ThrowIfDisposed();
         return _owner.Memory;
      }
   }

   /// <summary>Returns a stack-scoped <see cref="SecretBytes"/> view over the leased bytes.</summary>
   public SecretBytes AsSecretBytes()
   {
      lock (_gate)
      {
         ThrowIfDisposed();
         return new SecretBytes(_owner.Span);
      }
   }

   /// <summary>Attempts to copy the leased bytes into <paramref name="destination"/> without allocating.</summary>
   public bool TryCopyTo(Span<byte> destination, out int bytesWritten)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         var span = _owner.Span;

         if (destination.Length < span.Length)
         {
            bytesWritten = 0;
            return false;
         }

         span.CopyTo(destination);
         bytesWritten = span.Length;
         return true;
      }
   }

   /// <summary>Creates an independent disposable copy of this lease.</summary>
   public SecretLease Clone()
   {
      lock (_gate)
      {
         ThrowIfDisposed();
         return CopyFrom(_owner.Span);
      }
   }

   /// <summary>Decodes the leased secret bytes as a UTF-8 string. Prefer <see cref="AsSpan"/> on hot paths.</summary>
   public string ExposeUtf8String()
   {
      lock (_gate)
      {
         ThrowIfDisposed();
         return Encoding.UTF8.GetString(_owner.Span);
      }
   }

   /// <summary>Performs a constant-time equality check against another byte span.</summary>
   public bool FixedTimeEquals(ReadOnlySpan<byte> other)
   {
      lock (_gate)
      {
         ThrowIfDisposed();
         return CryptographicOperations.FixedTimeEquals(_owner.Span, other);
      }
   }

   /// <summary>Performs a constant-time equality check against another <see cref="SecretLease"/>.</summary>
   public bool FixedTimeEquals(SecretLease other)
   {
      ArgumentNullException.ThrowIfNull(other);

      if (ReferenceEquals(this, other))
      {
         lock (_gate)
         {
            ThrowIfDisposed();
            return true;
         }
      }

      var thisHash = RuntimeHelpers.GetHashCode(this);
      var otherHash = RuntimeHelpers.GetHashCode(other);

      if (thisHash < otherHash)
      {
         lock (_gate)
         {
            lock (other._gate)
            {
               ThrowIfDisposed();
               other.ThrowIfDisposed();
               return CryptographicOperations.FixedTimeEquals(_owner.Span, other._owner.Span);
            }
         }
      }

      if (thisHash > otherHash)
      {
         lock (other._gate)
         {
            lock (_gate)
            {
               ThrowIfDisposed();
               other.ThrowIfDisposed();
               return CryptographicOperations.FixedTimeEquals(_owner.Span, other._owner.Span);
            }
         }
      }

      lock (EqualTieBreakerGate)
      {
         lock (_gate)
         {
            lock (other._gate)
            {
               ThrowIfDisposed();
               other.ThrowIfDisposed();
               return CryptographicOperations.FixedTimeEquals(_owner.Span, other._owner.Span);
            }
         }
      }
   }

   /// <summary>Always returns a redacted placeholder to prevent accidental logging leaks.</summary>
   public override string ToString() => "[REDACTED]";

   /// <summary>Zeroes the underlying secret bytes and returns the pooled buffer.</summary>
   public void Dispose()
   {
      Dispose(disposing: true);
      GC.SuppressFinalize(this);
   }

   private void Dispose(bool disposing)
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      lock (_gate)
      {
         if (_owner.Length > 0)
         {
            CryptographicOperations.ZeroMemory(_owner.Span);
         }

         if (disposing || !Environment.HasShutdownStarted)
         {
            _owner.Dispose();
         }
      }
   }

   private void ThrowIfDisposed()
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         throw new ObjectDisposedException(nameof(SecretLease));
      }
   }
}
