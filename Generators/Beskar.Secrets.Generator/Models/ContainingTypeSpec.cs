namespace Beskar.Secrets.Generator.Models;

internal readonly record struct ContainingTypeSpec(
   string Accessibility,
   string Modifiers,
   string TypeKeyword,
   string TypeDeclarationName,
   string HintSegment);
