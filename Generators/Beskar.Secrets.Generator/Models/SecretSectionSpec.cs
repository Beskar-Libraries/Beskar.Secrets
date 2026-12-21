using Beskar.Secrets.Generator.Helpers.Memory;

namespace Beskar.Secrets.Generator.Models;

internal readonly record struct SecretSectionSpec(
   string? Namespace,
   SequenceArray<ContainingTypeSpec> ContainingTypes,
   string TypeName,
   string Accessibility,
   string Modifiers,
   string HintName,
   SequenceArray<SecretPropertySpec> Properties);
