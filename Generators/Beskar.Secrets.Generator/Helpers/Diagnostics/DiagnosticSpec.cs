using Beskar.Secrets.Generator.Helpers.Memory;

namespace Beskar.Secrets.Generator.Helpers.Diagnostics;

internal readonly record struct DiagnosticSpec(
   string DiagnosticId,
   SequenceArray<string> Arguments,
   LocationSpec? Location = null);
