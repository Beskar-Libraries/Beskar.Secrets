using Beskar.Secrets.Generator.Helpers.Memory;
using Microsoft.CodeAnalysis;

namespace Beskar.Secrets.Generator.Helpers.Diagnostics;

internal sealed class DiagnosticBuilder<T>(int initialCapacity = 8) : IDisposable
   where T : new()
{
   private readonly List<DiagnosticSpec> _diagnostics = new(initialCapacity);
   private bool _isDisposed;

   public bool HasDiagnostics => _diagnostics.Count > 0;

   public static DiagnosticBuilder<T> Create(int initialCapacity = 8)
      => new(initialCapacity);

   public static MaybeSpec<T> CreateSingle(
      string diagnosticId,
      Location? location = null,
      params ReadOnlySpan<string> arguments)
   {
      using var builder = Create(1);

      return builder
         .Add(diagnosticId, location, arguments)
         .Build();
   }

   public static MaybeSpec<T> CreateEmpty()
      => new(false, new T(), []);

   public DiagnosticBuilder<T> Add(
      string diagnosticId,
      Location? location = null,
      params ReadOnlySpan<string> arguments)
   {
      if (_isDisposed)
      {
         throw new ObjectDisposedException(nameof(DiagnosticBuilder<T>));
      }

      _diagnostics.Add(new DiagnosticSpec(
         diagnosticId,
         [.. arguments],
         LocationSpec.FromLocation(location)));

      return this;
   }

   public MaybeSpec<T> Build()
   {
      if (_isDisposed)
      {
         throw new InvalidOperationException("Cannot build a disposed DiagnosticBuilder.");
      }

      var diagnostics = _diagnostics.Count == 0
         ? new SequenceArray<DiagnosticSpec>([])
         : new SequenceArray<DiagnosticSpec>(_diagnostics.ToArray());

      return new MaybeSpec<T>(false, new T(), diagnostics);
   }

   public MaybeSpec<T> Build(T value)
   {
      if (_isDisposed)
      {
         throw new InvalidOperationException("Cannot build a disposed DiagnosticBuilder.");
      }

      var diagnostics = _diagnostics.Count == 0
         ? new SequenceArray<DiagnosticSpec>([])
         : new SequenceArray<DiagnosticSpec>(_diagnostics.ToArray());

      return new MaybeSpec<T>(true, value, diagnostics);
   }

   public void Dispose()
   {
      if (_isDisposed)
      {
         return;
      }

      _diagnostics.Clear();
      _isDisposed = true;
   }
}
