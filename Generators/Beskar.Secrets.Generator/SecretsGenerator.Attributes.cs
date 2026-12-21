using Microsoft.CodeAnalysis;

namespace Beskar.Secrets.Generator;

public sealed partial class SecretsGenerator
{
   private const string SecretSectionAttributeMetadataName = "Beskar.Secrets.Contracts.Attributes.SecretSectionAttribute";
   private const string SecretPropertyAttributeName = "SecretPropertyAttribute";
   private const string SecretLeaseTypeName = "SecretLease";

   private static AttributeData? FindSecretPropertyAttribute(ISymbol symbol)
   {
      var attributes = symbol.GetAttributes();

      for (var i = 0; i < attributes.Length; i++)
      {
         var attribute = attributes[i];

         if (IsSecretPropertyAttribute(attribute.AttributeClass))
         {
            return attribute;
         }
      }

      return null;
   }

   private static bool IsSecretPropertyAttribute(INamedTypeSymbol? symbol)
      => symbol is
      {
         Name: SecretPropertyAttributeName,
         Arity: 0,
         ContainingType: null,
         ContainingNamespace:
         {
            Name: "Attributes",
            ContainingNamespace:
            {
               Name: "Contracts",
               ContainingNamespace:
               {
                  Name: "Secrets",
                  ContainingNamespace:
                  {
                     Name: "Beskar",
                     ContainingNamespace.IsGlobalNamespace: true
                  }
               }
            }
         }
      };

   private static bool IsSecretLeaseType(ITypeSymbol typeSymbol)
      => typeSymbol is INamedTypeSymbol
      {
         Name: SecretLeaseTypeName,
         Arity: 0,
         ContainingType: null,
         ContainingNamespace:
         {
            Name: "Primitives",
            ContainingNamespace:
            {
               Name: "Contracts",
               ContainingNamespace:
               {
                  Name: "Secrets",
                  ContainingNamespace:
                  {
                     Name: "Beskar",
                     ContainingNamespace.IsGlobalNamespace: true
                  }
               }
            }
         }
      };

   private static bool TryGetNamedBool(AttributeData attribute, string name, out bool value)
   {
      var namedArgs = attribute.NamedArguments;

      for (var i = 0; i < namedArgs.Length; i++)
      {
         if (string.Equals(namedArgs[i].Key, name, StringComparison.Ordinal)
            && namedArgs[i].Value.Value is bool b)
         {
            value = b;
            return true;
         }
      }

      value = false;
      return false;
   }
}
