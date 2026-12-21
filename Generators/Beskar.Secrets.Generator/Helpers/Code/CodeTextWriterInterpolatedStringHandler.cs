using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Beskar.Secrets.Generator.Helpers.Memory;

namespace Beskar.Secrets.Generator.Helpers.Code;

[InterpolatedStringHandler]
[EditorBrowsable(EditorBrowsableState.Never)]
[StructLayout(LayoutKind.Auto)]
internal ref struct CodeTextWriterInterpolatedStringHandler
{
   private BufferWriter<char> _buffer;
   private readonly IFormatProvider _provider;

   public readonly ReadOnlySpan<char> WrittenSpan
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _buffer.WrittenSpan;
   }

   public CodeTextWriterInterpolatedStringHandler(
      int literalLength,
      int formattedCount,
      IFormatProvider? provider = null)
   {
      var estimatedLength = Math.Max(64, literalLength + (formattedCount * 16));

      _buffer = new BufferWriter<char>(estimatedLength);
      _provider = provider ?? CultureInfo.InvariantCulture;
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void AppendLiteral(string? value)
   {
      if (value is null)
      {
         return;
      }

      _buffer.Write(value.AsSpan());
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void AppendFormatted(string? value)
   {
      if (value is null)
      {
         return;
      }

      _buffer.Write(value.AsSpan());
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void AppendFormatted(scoped ReadOnlySpan<char> value)
      => _buffer.Write(value);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void AppendFormatted(char value)
      => _buffer.Add(value);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void AppendFormatted(int value, string? format = null)
      => AppendFormatted(value.ToString(format, _provider));

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void AppendFormatted(long value, string? format = null)
      => AppendFormatted(value.ToString(format, _provider));

   public void AppendFormatted<T>(T value, string? format = null)
   {
      if (value is null)
      {
         return;
      }

      var text = value is IFormattable formattable
         ? formattable.ToString(format, _provider)
         : value.ToString();

      AppendFormatted(text);
   }

   public void Dispose()
      => _buffer.Dispose();
}
