using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Beskar.Secrets.Generator.Helpers.Memory;

[CollectionBuilder(typeof(SequenceArrayCollectionBuilder), nameof(SequenceArrayCollectionBuilder.Create))]
internal readonly struct SequenceArray<T>
   : IReadOnlyList<T>, IEquatable<SequenceArray<T>>
{
   private readonly T[]? _array;

   public T[] Array => _array ?? [];

   public Span<T> Span => Array.AsSpan();

   public int Length => Array.Length;

   public int Count => Array.Length;

   public ref readonly T this[int index] => ref Array[index];

   public SequenceArray(T[] array)
   {
      _array = array;
   }

   public SequenceArray(ReadOnlySpan<T> span)
   {
      _array = span.Length == 0 ? [] : span.ToArray();
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public Span<T>.Enumerator GetEnumerator()
      => Span.GetEnumerator();

   public bool Equals(SequenceArray<T> other)
   {
      if (ReferenceEquals(Array, other.Array))
      {
         return true;
      }

      var left = Array;
      var right = other.Array;

      if (left.Length != right.Length)
      {
         return false;
      }

      var comparer = EqualityComparer<T>.Default;

      for (var i = 0; i < left.Length; i++)
      {
         if (!comparer.Equals(left[i], right[i]))
         {
            return false;
         }
      }

      return true;
   }

   public override bool Equals([NotNullWhen(true)] object? obj)
      => obj is SequenceArray<T> other && Equals(other);

   public override int GetHashCode()
   {
      var hash = 17;
      var items = Array;
      var comparer = EqualityComparer<T>.Default;

      unchecked
      {
         for (var i = 0; i < items.Length; i++)
         {
            var item = items[i];
            hash = (hash * 31) + (item is null ? 0 : comparer.GetHashCode(item));
         }
      }

      return hash;
   }

   T IReadOnlyList<T>.this[int index] => Array[index];

   IEnumerator<T> IEnumerable<T>.GetEnumerator()
      => ((IEnumerable<T>)Array).GetEnumerator();

   IEnumerator IEnumerable.GetEnumerator()
      => Array.GetEnumerator();

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static implicit operator ReadOnlySpan<T>(SequenceArray<T> array)
      => array.Span;

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static implicit operator SequenceArray<T>(T[] array)
      => new(array);

   public static bool operator ==(SequenceArray<T> left, SequenceArray<T> right)
      => left.Equals(right);

   public static bool operator !=(SequenceArray<T> left, SequenceArray<T> right)
      => !left.Equals(right);
}
