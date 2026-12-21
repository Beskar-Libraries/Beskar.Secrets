namespace Beskar.Secrets.Generator.Models;

internal readonly record struct SecretPropertySpec(
   string PropertyName,
   string SecretFullName,
   bool Required,
   bool IsNullable);
