using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Beskar.Secrets.Generator.Helpers.Memory;

[StructLayout(LayoutKind.Auto)]
internal ref struct BufferWriter<T>
{
   private SpanOwner<T> _initialSpanOwner;
   private MemoryOwner<T> _memoryOwner;
   private Span<T> _span;

   private readonly int _initialMinGrowCapacity;
   private bool _isGrown;
   private bool _isDisposed;
   private int _position;

   public readonly int Position
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get
      {
         ThrowIfDisposed();
         return _position;
      }
   }

   public readonly ReadOnlySpan<T> WrittenSpan
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get
      {
         ThrowIfDisposed();
         return _span.Slice(0, _position);
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public BufferWriter(Span<T> startBuffer, int initialMinGrowCapacity = -1)
   {
      _initialSpanOwner = new SpanOwner<T>(startBuffer);
      _memoryOwner = default;
      _span = startBuffer;
      _initialMinGrowCapacity = initialMinGrowCapacity;
      _isGrown = false;
      _isDisposed = false;
      _position = 0;
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public BufferWriter(int minSize, int initialMinGrowCapacity = -1)
   {
      _initialSpanOwner = default;
      _memoryOwner = new MemoryOwner<T>(minSize);
      _span = _memoryOwner.Span;
      _initialMinGrowCapacity = initialMinGrowCapacity;
      _isGrown = true;
      _isDisposed = false;
      _position = 0;
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void Fill(T value)
   {
      ThrowIfDisposed();
      _span.Fill(value);
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void Add(T value)
   {
      ThrowIfDisposed();

      if (_span.Length - _position < 1)
      {
         Resize(1);
      }

      _span[_position++] = value;
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void Write(scoped ReadOnlySpan<T> span)
   {
      ThrowIfDisposed();

      if (span.IsEmpty)
      {
         return;
      }

      var freeCapacity = _span.Length - _position;

      if (freeCapacity < span.Length)
      {
         Resize(span.Length - freeCapacity);
      }

      span.CopyTo(_span.Slice(_position));
      _position += span.Length;
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public Span<T> AcquireSpan(int length, bool movePosition = true)
   {
      ThrowIfDisposed();

      var start = _position;
      var freeCapacity = _span.Length - _position;

      if (freeCapacity < length)
      {
         Resize(length - freeCapacity);
      }

      if (movePosition)
      {
         _position += length;
      }

      return _span.Slice(start, length);
   }

   public void Dispose()
   {
      if (_isDisposed)
      {
         return;
      }

      _isDisposed = true;

      if (_isGrown)
      {
         _memoryOwner.Dispose();
      }
      else
      {
         _initialSpanOwner.Dispose();
      }

      _span = Span<T>.Empty;
      _position = -1;
   }

   private void Resize(int requestedSize)
   {
      var currentLength = _isGrown ? _memoryOwner.Length : _initialSpanOwner.Length;
      int newSize;

      if (!_isGrown && _initialMinGrowCapacity >= requestedSize)
      {
         newSize = currentLength + _initialMinGrowCapacity;
      }
      else
      {
         var growBy = Math.Max(requestedSize, Math.Max(currentLength, 256));
         var candidate = (long)currentLength + growBy;
         newSize = (int)Math.Min(candidate, (long)int.MaxValue - 1);
      }

      var newOwner = new MemoryOwner<T>(newSize);
      _span.Slice(0, _position).CopyTo(newOwner.Span);

      if (_isGrown)
      {
         _memoryOwner.Dispose();
      }
      else
      {
         _initialSpanOwner.Dispose();
         _isGrown = true;
      }

      _memoryOwner = newOwner;
      _span = _memoryOwner.Span;
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   private readonly void ThrowIfDisposed()
   {
      if (_isDisposed)
      {
         throw new ObjectDisposedException(nameof(BufferWriter<T>));
      }
   }
}
