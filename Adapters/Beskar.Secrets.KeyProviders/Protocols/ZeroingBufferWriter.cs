using System.Buffers;
using System.Security.Cryptography;

namespace Beskar.Secrets.KeyProviders.Protocols;

internal sealed class ZeroingBufferWriter : IBufferWriter<byte>, IDisposable
{
   private byte[]? _buffer;
   private int _written;

   internal ZeroingBufferWriter(int initialCapacity = 256)
   {
      var size = Math.Max(64, initialCapacity);
      _buffer = ArrayPool<byte>.Shared.Rent(size);
      _written = 0;
   }

   internal ReadOnlySpan<byte> WrittenSpan
   {
      get
      {
         ObjectDisposedException.ThrowIf(_buffer is null, this);
         return _buffer.AsSpan(0, _written);
      }
   }

   public void Advance(int count)
   {
      ObjectDisposedException.ThrowIf(_buffer is null, this);
      ArgumentOutOfRangeException.ThrowIfNegative(count);

      if (_written > _buffer.Length - count)
      {
         throw new InvalidOperationException("Cannot advance past the end of the rented buffer.");
      }

      _written += count;
   }

   public Memory<byte> GetMemory(int sizeHint = 0)
   {
      EnsureCapacity(sizeHint);
      return _buffer.AsMemory(_written);
   }

   public Span<byte> GetSpan(int sizeHint = 0)
   {
      EnsureCapacity(sizeHint);
      return _buffer.AsSpan(_written);
   }

   public void Dispose()
   {
      var buffer = Interlocked.Exchange(ref _buffer, null);

      if (buffer is null)
      {
         return;
      }

      CryptographicOperations.ZeroMemory(buffer);
      ArrayPool<byte>.Shared.Return(buffer);
   }

   private void EnsureCapacity(int sizeHint)
   {
      ObjectDisposedException.ThrowIf(_buffer is null, this);
      ArgumentOutOfRangeException.ThrowIfNegative(sizeHint);

      var needed = sizeHint == 0 ? 1 : sizeHint;
      var available = _buffer.Length - _written;

      if (available >= needed)
      {
         return;
      }

      var requiredTotal = checked(_written + needed);
      var newSize = Math.Max(requiredTotal, _buffer.Length <= int.MaxValue / 2 ? _buffer.Length * 2 : requiredTotal);
      var next = ArrayPool<byte>.Shared.Rent(newSize);

      _buffer.AsSpan(0, _written).CopyTo(next);
      CryptographicOperations.ZeroMemory(_buffer);
      ArrayPool<byte>.Shared.Return(_buffer);
      _buffer = next;
   }
}
