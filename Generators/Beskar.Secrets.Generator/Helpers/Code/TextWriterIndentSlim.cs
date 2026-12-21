using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Beskar.Secrets.Generator.Helpers.Memory;

namespace Beskar.Secrets.Generator.Helpers.Code;

[StructLayout(LayoutKind.Auto)]
internal ref struct TextWriterIndentSlim
{
   public const char DefaultNewLine = '\n';
   public const char DefaultIndent = ' ';
   public const int DefaultIndentSize = 3;

   private BufferWriter<char> _indentCache;
   private ReadOnlySpan<char> _currentLevelBuffer;
   private BufferWriter<char> _buffer;
   private int _currentLevel;

   public readonly ReadOnlySpan<char> WrittenSpan
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _buffer.WrittenSpan;
   }

   public char IndentCharacter { [MethodImpl(MethodImplOptions.AggressiveInlining)] get; }

   public char NewLineCharacter { [MethodImpl(MethodImplOptions.AggressiveInlining)] get; }

   public int IndentSize { [MethodImpl(MethodImplOptions.AggressiveInlining)] get; }

   public readonly int CurrentIndentLevel
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _currentLevel;
   }

   public TextWriterIndentSlim(
      Span<char> buffer,
      Span<char> indentBuffer,
      int indentSize = DefaultIndentSize,
      char indentChar = DefaultIndent,
      char newLineChar = DefaultNewLine,
      int initialMinGrowCapacity = 1024)
   {
      NewLineCharacter = newLineChar;
      IndentCharacter = indentChar;
      IndentSize = indentSize;

      _buffer = new BufferWriter<char>(buffer, initialMinGrowCapacity);
      _currentLevel = 0;

      _indentCache = new BufferWriter<char>(indentBuffer);
      _indentCache.Fill(IndentCharacter);
      _currentLevelBuffer = ReadOnlySpan<char>.Empty;
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteLine()
      => _buffer.Add(NewLineCharacter);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteLineIf(bool condition)
   {
      if (condition)
      {
         WriteLine();
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteLineIf(bool condition, scoped ReadOnlySpan<char> content, bool multiLine = false)
   {
      if (condition)
      {
         WriteLine(content, multiLine);
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteLine(scoped ReadOnlySpan<char> content, bool multiLine = false)
   {
      Write(content, multiLine);
      WriteLine();
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteLine(string text, bool multiLine = false)
   {
      Write(text.AsSpan(), multiLine);
      WriteLine();
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteText(string text)
      => WriteText(text.AsSpan());

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteText(scoped ReadOnlySpan<char> text)
   {
      AddIndentOnDemand();
      _buffer.Write(text);
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteChar(char value)
   {
      AddIndentOnDemand();
      _buffer.Add(value);
   }

   public void Write(scoped ReadOnlySpan<char> text, bool multiLine = false)
   {
      if (!multiLine)
      {
         WriteText(text);
         return;
      }

      while (text.Length > 0)
      {
         var newLinePos = text.IndexOf(NewLineCharacter);

         if (newLinePos >= 0)
         {
            var line = text.Slice(0, newLinePos);

            if (!line.IsEmpty)
            {
               WriteText(line);
            }

            WriteLine();
            text = text.Slice(newLinePos + 1);
         }
         else
         {
            WriteText(text);
            break;
         }
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void Write(string text, bool multiLine = false)
      => Write(text.AsSpan(), multiLine);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteIf(bool condition, scoped ReadOnlySpan<char> content, bool multiLine = false)
   {
      if (condition)
      {
         Write(content, multiLine);
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void UpIndent()
   {
      _currentLevel++;
      _currentLevelBuffer = GetCurrentIndentBuffer();
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void DownIndent()
   {
      _currentLevel--;

      if (_currentLevel < 0)
      {
         throw new ArgumentOutOfRangeException(nameof(_currentLevel), "Indentation level cannot be negative.");
      }

      _currentLevelBuffer = GetCurrentIndentBuffer();
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public ReadOnlySpan<char> GetCurrentIndentBuffer()
   {
      if (_currentLevel == 0)
      {
         return ReadOnlySpan<char>.Empty;
      }

      var levelCount = IndentSize * _currentLevel;

      while (_indentCache.Position < levelCount)
      {
         _indentCache.Add(IndentCharacter);
      }

      return _indentCache.WrittenSpan.Slice(0, levelCount);
   }

   public override string ToString()
      => _buffer.WrittenSpan.ToString();

   public void Dispose()
   {
      _buffer.Dispose();
      _indentCache.Dispose();
   }

   private void AddIndentOnDemand()
   {
      if (_currentLevelBuffer.IsEmpty)
      {
         return;
      }

      var written = _buffer.WrittenSpan;

      if (written.Length == 0 || written[written.Length - 1] == NewLineCharacter)
      {
         _buffer.Write(_currentLevelBuffer);
      }
   }
}
