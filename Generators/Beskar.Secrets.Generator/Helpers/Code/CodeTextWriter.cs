using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Beskar.Secrets.Generator.Helpers.Code;

[StructLayout(LayoutKind.Sequential)]
internal ref struct CodeTextWriter
{
   private TextWriterIndentSlim _writer;

   public readonly ReadOnlySpan<char> WrittenSpan
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _writer.WrittenSpan;
   }

   public CodeTextWriter(
      Span<char> buffer,
      Span<char> indentBuffer,
      int indentSize = TextWriterIndentSlim.DefaultIndentSize,
      char indentChar = TextWriterIndentSlim.DefaultIndent,
      char newLineChar = TextWriterIndentSlim.DefaultNewLine,
      int initialMinGrowCapacity = 1024)
   {
      _writer = new TextWriterIndentSlim(
         buffer,
         indentBuffer,
         indentSize,
         indentChar,
         newLineChar,
         initialMinGrowCapacity);
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void OpenBody()
   {
      WriteLine("{");
      UpIndent();
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void CloseBody()
   {
      DownIndent();
      WriteLine("}");
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void CloseBodySemicolon()
   {
      DownIndent();
      WriteLine("};");
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteLine()
      => _writer.WriteLine();

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteLineIf(bool condition)
      => _writer.WriteLineIf(condition);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteLineIf(bool condition, scoped ReadOnlySpan<char> content, bool multiLine = false)
      => _writer.WriteLineIf(condition, content, multiLine);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteLine(scoped ReadOnlySpan<char> content, bool multiLine = false)
      => _writer.WriteLine(content, multiLine);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteLine(string text, bool multiLine = false)
      => _writer.WriteLine(text, multiLine);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void Write(scoped ReadOnlySpan<char> text, bool multiLine = false)
      => _writer.Write(text, multiLine);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void Write(string text, bool multiLine = false)
      => _writer.Write(text, multiLine);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteChar(char value)
      => _writer.WriteChar(value);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void WriteIf(bool condition, scoped ReadOnlySpan<char> content, bool multiLine = false)
      => _writer.WriteIf(condition, content, multiLine);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void UpIndent()
      => _writer.UpIndent();

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public void DownIndent()
      => _writer.DownIndent();

   public override string ToString()
      => _writer.WrittenSpan.ToString();

   public void Dispose()
      => _writer.Dispose();
}
