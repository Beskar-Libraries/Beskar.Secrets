using System.Globalization;
using System.Text;
using Beskar.Secrets.Generator.Helpers.Diagnostics;
using Beskar.Secrets.Generator.Helpers.Memory;
using Beskar.Secrets.Generator.Models;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Beskar.Secrets.Generator;

public sealed partial class SecretsGenerator
{
   private static MaybeSpec<SecretSectionSpec> TransformSection(
      GeneratorAttributeSyntaxContext context,
      CancellationToken ct)
   {
      ct.ThrowIfCancellationRequested();

      if (context.TargetNode is not TypeDeclarationSyntax typeSyntax
         || context.TargetSymbol is not INamedTypeSymbol typeSymbol)
      {
         return DiagnosticBuilder<SecretSectionSpec>.CreateEmpty();
      }

      using var diagnostics = DiagnosticBuilder<SecretSectionSpec>.Create();

      if (!HasModifier(typeSyntax.Modifiers, SyntaxKind.PartialKeyword))
      {
         diagnostics.Add(
            MustBePartialRule.Id,
            typeSyntax.Identifier.GetLocation(),
            typeSymbol.Name);

         return diagnostics.Build();
      }

      if (HasModifier(typeSyntax.Modifiers, SyntaxKind.FileKeyword) || typeSymbol.IsFileLocal)
      {
         diagnostics.Add(
            FileLocalTypeNotSupportedRule.Id,
            typeSyntax.Identifier.GetLocation(),
            typeSymbol.Name);

         return diagnostics.Build();
      }

      if (typeSyntax is not ClassDeclarationSyntax
         || typeSymbol.IsStatic
         || typeSymbol.IsAbstract
         || typeSymbol.Arity > 0
         || !HasParameterlessConstructor(typeSymbol))
      {
         diagnostics.Add(
            UnsupportedSectionTypeRule.Id,
            typeSyntax.Identifier.GetLocation(),
            typeSymbol.Name);

         return diagnostics.Build();
      }

      var containingTypes = CollectContainingTypes(typeSyntax, typeSymbol, diagnostics);

      if (diagnostics.HasDiagnostics)
      {
         return diagnostics.Build();
      }

      var prefix = string.Empty;

      if (context.Attributes.Length > 0
         && context.Attributes[0].ConstructorArguments.Length > 0
         && context.Attributes[0].ConstructorArguments[0].Value is string rawPrefix)
      {
         prefix = rawPrefix.Trim().Trim('/');
      }

      var properties = new List<SecretPropertySpec>();
      var seenPaths = new HashSet<string>(StringComparer.Ordinal);
      var members = typeSymbol.GetMembers();

      for (var i = 0; i < members.Length; i++)
      {
         ct.ThrowIfCancellationRequested();

         if (members[i] is not IPropertySymbol propSymbol)
         {
            continue;
         }

         var attr = FindSecretPropertyAttribute(propSymbol);

         if (attr is null)
         {
            continue;
         }

         var propLocation = propSymbol.Locations.Length > 0
            ? propSymbol.Locations[0]
            : typeSyntax.Identifier.GetLocation();

         var propertyValid = true;

         if (!IsSecretLeaseType(propSymbol.Type))
         {
            diagnostics.Add(InvalidPropertyTypeRule.Id, propLocation, propSymbol.Name);
            propertyValid = false;
         }

         if (propSymbol.IsStatic || propSymbol.IsIndexer || propSymbol.SetMethod is null)
         {
            diagnostics.Add(PropertyMissingSetterRule.Id, propLocation, propSymbol.Name);
            propertyValid = false;
         }

         var relativeName = string.Empty;

         if (attr.ConstructorArguments.Length > 0
            && attr.ConstructorArguments[0].Value is string rawName)
         {
            relativeName = rawName.Trim().Trim('/');
         }

         if (string.IsNullOrWhiteSpace(relativeName))
         {
            diagnostics.Add(EmptySecretNameRule.Id, propLocation, propSymbol.Name);
            propertyValid = false;
         }

         if (!propertyValid)
         {
            continue;
         }

         var fullName = string.IsNullOrEmpty(prefix)
            ? relativeName
            : string.Concat(prefix, "/", relativeName);

         if (!seenPaths.Add(fullName))
         {
            diagnostics.Add(DuplicateSecretPathRule.Id, propLocation, fullName, typeSymbol.Name);
            continue;
         }

         var required = !TryGetNamedBool(attr, "Required", out var requiredFlag) || requiredFlag;
         var isNullable = propSymbol.NullableAnnotation == NullableAnnotation.Annotated;

         if (!required && propSymbol.NullableAnnotation == NullableAnnotation.NotAnnotated)
         {
            diagnostics.Add(OptionalPropertyMustBeNullableRule.Id, propLocation, propSymbol.Name);
            continue;
         }

         properties.Add(new SecretPropertySpec(
            PropertyName: propSymbol.Name,
            SecretFullName: fullName,
            Required: required,
            IsNullable: isNullable));
      }

      if (diagnostics.HasDiagnostics)
      {
         return diagnostics.Build();
      }

      var ns = FormatNamespace(typeSymbol.ContainingNamespace);
      var hintName = BuildHintName(typeSymbol.ContainingNamespace, containingTypes, typeSymbol.Name);
      var modifiers = ResolveExtraModifiers(typeSyntax);

      var spec = new SecretSectionSpec(
         Namespace: ns,
         ContainingTypes: new SequenceArray<ContainingTypeSpec>(containingTypes),
         TypeName: typeSymbol.Name,
         Accessibility: FormatAccessibility(typeSymbol.DeclaredAccessibility),
         Modifiers: modifiers,
         HintName: hintName,
         Properties: new SequenceArray<SecretPropertySpec>(properties.ToArray()));

      return diagnostics.Build(spec);
   }

   internal static string EscapeIdentifier(string identifier)
   {
      if (SyntaxFacts.GetKeywordKind(identifier) != SyntaxKind.None
         || SyntaxFacts.GetContextualKeywordKind(identifier) != SyntaxKind.None)
      {
         return string.Concat("@", identifier);
      }

      return identifier;
   }

   internal static string EscapeStringLiteral(string value)
   {
      var sb = new StringBuilder(value.Length + 2);
      sb.Append('"');

      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         switch (ch)
         {
            case '\\':
               sb.Append("\\\\");
               break;
            case '"':
               sb.Append("\\\"");
               break;
            case '\r':
               sb.Append("\\r");
               break;
            case '\n':
               sb.Append("\\n");
               break;
            case '\t':
               sb.Append("\\t");
               break;
            case '\0':
               sb.Append("\\0");
               break;
            case '\u0085':
               sb.Append("\\u0085");
               break;
            case '\u2028':
               sb.Append("\\u2028");
               break;
            case '\u2029':
               sb.Append("\\u2029");
               break;
            default:
               sb.Append(ch);
               break;
         }
      }

      sb.Append('"');
      return sb.ToString();
   }

   private static bool HasModifier(SyntaxTokenList modifiers, SyntaxKind kind)
   {
      for (var i = 0; i < modifiers.Count; i++)
      {
         if (modifiers[i].IsKind(kind))
         {
            return true;
         }
      }

      return false;
   }

   private static bool HasParameterlessConstructor(INamedTypeSymbol typeSymbol)
   {
      var constructors = typeSymbol.InstanceConstructors;

      for (var i = 0; i < constructors.Length; i++)
      {
         var parameters = constructors[i].Parameters;
         var allOptional = true;

         for (var j = 0; j < parameters.Length; j++)
         {
            if (!parameters[j].IsOptional)
            {
               allOptional = false;
               break;
            }
         }

         if (allOptional)
         {
            return true;
         }
      }

      return false;
   }

   private static ContainingTypeSpec[] CollectContainingTypes(
      TypeDeclarationSyntax typeSyntax,
      INamedTypeSymbol typeSymbol,
      DiagnosticBuilder<SecretSectionSpec> diagnostics)
   {
      var list = new List<ContainingTypeSpec>();
      var parentNode = typeSyntax.Parent;
      var parentSymbol = typeSymbol.ContainingType;

      while (parentNode is TypeDeclarationSyntax parentSyntax && parentSymbol is not null)
      {
         if (!HasModifier(parentSyntax.Modifiers, SyntaxKind.PartialKeyword))
         {
            diagnostics.Add(
               EnclosingTypeMustBePartialRule.Id,
               parentSyntax.Identifier.GetLocation(),
               parentSymbol.Name,
               typeSymbol.Name);
         }

         if (HasModifier(parentSyntax.Modifiers, SyntaxKind.FileKeyword) || parentSymbol.IsFileLocal)
         {
            diagnostics.Add(
               FileLocalTypeNotSupportedRule.Id,
               parentSyntax.Identifier.GetLocation(),
               parentSymbol.Name);
         }

         var declarationName = FormatTypeDeclarationName(parentSymbol);
         var hintSegment = parentSymbol.Arity > 0
            ? string.Concat(parentSymbol.Name, "_", parentSymbol.Arity.ToString(CultureInfo.InvariantCulture))
            : parentSymbol.Name;

         list.Add(new ContainingTypeSpec(
            Accessibility: FormatAccessibility(parentSymbol.DeclaredAccessibility),
            Modifiers: ResolveEnclosingModifiers(parentSyntax),
            TypeKeyword: ResolveTypeKeyword(parentSyntax),
            TypeDeclarationName: declarationName,
            HintSegment: hintSegment));

         parentNode = parentSyntax.Parent;
         parentSymbol = parentSymbol.ContainingType;
      }

      list.Reverse();
      return list.ToArray();
   }

   private static string FormatTypeDeclarationName(INamedTypeSymbol symbol)
   {
      var escapedName = EscapeIdentifier(symbol.Name);

      if (symbol.TypeParameters.Length == 0)
      {
         return escapedName;
      }

      var sb = new StringBuilder(escapedName);
      sb.Append('<');

      for (var i = 0; i < symbol.TypeParameters.Length; i++)
      {
         if (i > 0)
         {
            sb.Append(", ");
         }

         sb.Append(EscapeIdentifier(symbol.TypeParameters[i].Name));
      }

      sb.Append('>');
      return sb.ToString();
   }

   private static string? FormatNamespace(INamespaceSymbol namespaceSymbol)
   {
      if (namespaceSymbol.IsGlobalNamespace)
      {
         return null;
      }

      var segments = CollectNamespaceSegments(namespaceSymbol);
      var sb = new StringBuilder();

      for (var i = 0; i < segments.Count; i++)
      {
         if (i > 0)
         {
            sb.Append('.');
         }

         sb.Append(EscapeIdentifier(segments[i]));
      }

      return sb.ToString();
   }

   private static List<string> CollectNamespaceSegments(INamespaceSymbol namespaceSymbol)
   {
      var segments = new List<string>();
      var current = namespaceSymbol;

      while (current is not null && !current.IsGlobalNamespace)
      {
         segments.Add(current.Name);
         current = current.ContainingNamespace;
      }

      segments.Reverse();
      return segments;
   }

   private static string FormatAccessibility(Accessibility accessibility)
      => accessibility switch
      {
         Accessibility.Public => "public",
         Accessibility.Internal => "internal",
         Accessibility.Protected => "protected",
         Accessibility.ProtectedOrInternal => "protected internal",
         Accessibility.ProtectedAndInternal => "private protected",
         Accessibility.Private => "private",
         _ => "internal"
      };

   private static string ResolveTypeKeyword(TypeDeclarationSyntax syntax)
      => syntax switch
      {
         RecordDeclarationSyntax r when r.ClassOrStructKeyword.IsKind(SyntaxKind.StructKeyword) => "record struct",
         RecordDeclarationSyntax => "record",
         StructDeclarationSyntax => "struct",
         _ => "class"
      };

   private static string ResolveExtraModifiers(TypeDeclarationSyntax syntax)
   {
      if (HasModifier(syntax.Modifiers, SyntaxKind.SealedKeyword))
      {
         return "sealed ";
      }

      if (HasModifier(syntax.Modifiers, SyntaxKind.ReadOnlyKeyword))
      {
         return "readonly ";
      }

      return string.Empty;
   }

   private static string ResolveEnclosingModifiers(TypeDeclarationSyntax syntax)
   {
      if (HasModifier(syntax.Modifiers, SyntaxKind.StaticKeyword))
      {
         return "static ";
      }

      if (HasModifier(syntax.Modifiers, SyntaxKind.AbstractKeyword))
      {
         return "abstract ";
      }

      return ResolveExtraModifiers(syntax);
   }

   private static string BuildHintName(INamespaceSymbol namespaceSymbol, ContainingTypeSpec[] containingTypes, string typeName)
   {
      var sb = new StringBuilder();

      if (!namespaceSymbol.IsGlobalNamespace)
      {
         var segments = CollectNamespaceSegments(namespaceSymbol);

         for (var i = 0; i < segments.Count; i++)
         {
            sb.Append(segments[i]);
            sb.Append('.');
         }
      }

      for (var i = 0; i < containingTypes.Length; i++)
      {
         sb.Append(containingTypes[i].HintSegment);
         sb.Append('.');
      }

      sb.Append(typeName);
      sb.Append(".Secrets.g.cs");

      return sb.ToString();
   }
}
