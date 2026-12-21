using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Beskar.Secrets.Generator.Helpers.Memory;

[StructLayout(LayoutKind.Auto)]
internal ref struct SpanOwner<T>
{
   private ArrayPool<T>? _pool;
   private T[]? _buffer;
   private int _length;
   private Span<T> _span;

   public readonly Span<T> Span
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get
      {
         if (_length < 0)
         {
            throw new ObjectDisposedException(nameof(SpanOwner<T>));
         }

         return _span;
      }
   }

   public readonly int Length
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get
      {
         if (_length < 0)
         {
            throw new ObjectDisposedException(nameof(SpanOwner<T>));
         }

         return _length;
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public SpanOwner(Span<T> span)
   {
      _pool = null;
      _buffer = null;
      _length = span.Length;
      _span = span;
   }

   public SpanOwner(int minSize, bool clearArray = true, ArrayPool<T>? pool = null)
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
         _span = Span<T>.Empty;
         return;
      }

      _pool = pool ?? ArrayPool<T>.Shared;
      _buffer = _pool.Rent(minSize);
      _span = _buffer.AsSpan(0, minSize);
      _length = minSize;

      if (clearArray)
      {
         _span.Clear();
      }
   }

   public void Dispose()
   {
      if (_length < 0)
      {
         return;
      }

      _length = -1;
      _span = Span<T>.Empty;

      var buffer = _buffer;

      if (buffer is null || _pool is null)
      {
         return;
      }

      _buffer = null;
      _pool.Return(buffer, clearArray: !typeof(T).IsPrimitive);
   }
}
