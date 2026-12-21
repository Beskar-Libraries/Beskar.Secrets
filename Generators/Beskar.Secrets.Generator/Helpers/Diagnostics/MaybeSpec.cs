using Beskar.Secrets.Generator.Helpers.Memory;

namespace Beskar.Secrets.Generator.Helpers.Diagnostics;

internal readonly record struct MaybeSpec<T>(
   bool HasValue,
   T Value,
   SequenceArray<DiagnosticSpec> Diagnostics);
