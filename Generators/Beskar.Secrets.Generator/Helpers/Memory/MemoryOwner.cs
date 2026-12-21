using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Beskar.Secrets.Generator.Helpers.Memory;

[StructLayout(LayoutKind.Auto)]
internal struct MemoryOwner<T> : IDisposable
{
   private ArrayPool<T>? _pool;
   private T[]? _buffer;
   private int _length;

   public readonly int Length
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get
      {
         if (_length < 0)
         {
            throw new ObjectDisposedException(nameof(MemoryOwner<T>));
         }

         return _length;
      }
   }

   public readonly Span<T> Span
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get
      {
         if (_length < 0)
         {
            throw new ObjectDisposedException(nameof(MemoryOwner<T>));
         }

         return _buffer is null ? Span<T>.Empty : _buffer.AsSpan(0, _length);
      }
   }

   public MemoryOwner(int minSize, bool clearArray = false, ArrayPool<T>? pool = null)
   {
      if (minSize < 0)
      {
         throw new ArgumentOutOfRangeException(nameof(minSize), "Size must be non-negative.");
      }

      if (minSize == 0)
      {
         _pool = null;
         _buffer = null;
         _length = 0;
         return;
      }

      _pool = pool ?? ArrayPool<T>.Shared;
      _buffer = _pool.Rent(minSize);
      _length = minSize;

      if (clearArray)
      {
         _buffer.AsSpan(0, minSize).Clear();
      }
   }

   public void Dispose()
   {
      if (_length < 0)
      {
         return;
      }

      _length = -1;

      var buffer = _buffer;

      if (buffer is null || _pool is null)
      {
         return;
      }

      _buffer = null;
      _pool.Return(buffer, clearArray: !typeof(T).IsPrimitive);
   }
}
