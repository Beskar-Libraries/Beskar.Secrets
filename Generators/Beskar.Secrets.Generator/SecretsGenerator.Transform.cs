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
         || !TryResolveParameterlessConstructor(typeSymbol, out var parameterlessCtorSetsRequired))
      {
         diagnostics.Add(
            UnsupportedSectionTypeRule.Id,
            typeSyntax.Identifier.GetLocation(),
            typeSymbol.Name);

         return diagnostics.Build();
      }

      var containingTypes = CollectContainingTypes(typeSyntax, typeSymbol, diagnostics);
      ValidateConflictingAndRequiredMembers(typeSyntax, typeSymbol, parameterlessCtorSetsRequired, diagnostics);

      if (diagnostics.HasDiagnostics)
      {
         return diagnostics.Build();
      }

      var prefix = string.Empty;

      if (context.Attributes.Length > 0
         && context.Attributes[0].ConstructorArguments.Length > 0
         && context.Attributes[0].ConstructorArguments[0].Value is string rawPrefix)
      {
         prefix = NormalizePath(rawPrefix);

         if (prefix.Length > 0 && HasInvalidPathSegment(prefix))
         {
            diagnostics.Add(InvalidSecretPathRule.Id, typeSyntax.Identifier.GetLocation(), prefix, typeSymbol.Name);
            return diagnostics.Build();
         }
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
            relativeName = NormalizePath(rawName);
         }

         if (string.IsNullOrWhiteSpace(relativeName))
         {
            diagnostics.Add(EmptySecretNameRule.Id, propLocation, propSymbol.Name);
            propertyValid = false;
         }
         else if (HasInvalidPathSegment(relativeName))
         {
            diagnostics.Add(InvalidSecretPathRule.Id, propLocation, relativeName, propSymbol.Name);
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

   private static string NormalizePath(string raw)
      => raw.Trim().Trim('/').Trim();

   private static bool HasInvalidPathSegment(string normalizedPath)
   {
      var segmentStart = 0;

      for (var i = 0; i <= normalizedPath.Length; i++)
      {
         if (i < normalizedPath.Length && normalizedPath[i] != '/')
         {
            continue;
         }

         var segmentLen = i - segmentStart;

         if (segmentLen == 0)
         {
            return true;
         }

         var allWhitespace = true;

         for (var j = segmentStart; j < i; j++)
         {
            if (!char.IsWhiteSpace(normalizedPath[j]))
            {
               allWhitespace = false;
               break;
            }
         }

         if (allWhitespace)
         {
            return true;
         }

         segmentStart = i + 1;
      }

      return false;
   }

   private static bool TryResolveParameterlessConstructor(
      INamedTypeSymbol typeSymbol,
      out bool setsRequiredMembers)
   {
      setsRequiredMembers = false;
      var constructors = typeSymbol.InstanceConstructors;
      IMethodSymbol? optionalCandidate = null;
      var optionalCount = 0;

      for (var i = 0; i < constructors.Length; i++)
      {
         var ctor = constructors[i];
         var parameters = ctor.Parameters;

         if (parameters.Length == 0)
         {
            setsRequiredMembers = HasSetsRequiredMembersAttribute(ctor);
            return true;
         }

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
            optionalCandidate = ctor;
            optionalCount++;
         }
      }

      if (optionalCount == 1 && optionalCandidate is not null)
      {
         setsRequiredMembers = HasSetsRequiredMembersAttribute(optionalCandidate);
         return true;
      }

      return false;
   }

   private static bool HasSetsRequiredMembersAttribute(IMethodSymbol ctor)
   {
      var attrs = ctor.GetAttributes();

      for (var i = 0; i < attrs.Length; i++)
      {
         var attrClass = attrs[i].AttributeClass;

         if (attrClass is not null
            && string.Equals(attrClass.Name, "SetsRequiredMembersAttribute", StringComparison.Ordinal)
            && string.Equals(attrClass.ContainingNamespace?.ToDisplayString(), "System.Diagnostics.CodeAnalysis", StringComparison.Ordinal))
         {
            return true;
         }
      }

      return false;
   }

   private static void ValidateConflictingAndRequiredMembers(
      TypeDeclarationSyntax typeSyntax,
      INamedTypeSymbol typeSymbol,
      bool parameterlessCtorSetsRequired,
      DiagnosticBuilder<SecretSectionSpec> diagnostics)
   {
      var fallbackLocation = typeSyntax.Identifier.GetLocation();
      var declaredMembers = typeSymbol.GetMembers();

      for (var i = 0; i < declaredMembers.Length; i++)
      {
         var member = declaredMembers[i];

         if (member.IsImplicitlyDeclared)
         {
            continue;
         }

         var memberLocation = member.Locations.Length > 0 ? member.Locations[0] : fallbackLocation;

         if (member is IMethodSymbol method)
         {
            if (method.MethodKind == MethodKind.Ordinary)
            {
               if (string.Equals(method.Name, "ToString", StringComparison.Ordinal) && method.Parameters.Length == 0)
               {
                  diagnostics.Add(ConflictingMemberRule.Id, memberLocation, typeSymbol.Name, "ToString()");
               }
               else if (string.Equals(method.Name, "Dispose", StringComparison.Ordinal) && method.Parameters.Length == 0)
               {
                  diagnostics.Add(ConflictingMemberRule.Id, memberLocation, typeSymbol.Name, "Dispose()");
               }
               else if ((string.Equals(method.Name, "LoadAsync", StringComparison.Ordinal)
                     || string.Equals(method.Name, "ReloadAsync", StringComparison.Ordinal))
                  && method.Parameters.Length is 1 or 2)
               {
                  diagnostics.Add(ConflictingMemberRule.Id, memberLocation, typeSymbol.Name, method.Name);
               }
            }
         }
         else if (member.Name is "IsDisposed" or "LoadedVersions" or "SecretPaths" or "_secretsDisposed")
         {
            diagnostics.Add(ConflictingMemberRule.Id, memberLocation, typeSymbol.Name, member.Name);
         }

         if (!parameterlessCtorSetsRequired)
         {
            if (member is IPropertySymbol prop && prop.IsRequired && FindSecretPropertyAttribute(prop) is null)
            {
               diagnostics.Add(RequiredNonSecretMemberRule.Id, memberLocation, typeSymbol.Name, prop.Name);
            }
            else if (member is IFieldSymbol field && field.IsRequired)
            {
               diagnostics.Add(RequiredNonSecretMemberRule.Id, memberLocation, typeSymbol.Name, field.Name);
            }
         }
      }

      var baseType = typeSymbol.BaseType;

      while (baseType is not null && baseType.SpecialType != SpecialType.System_Object)
      {
         var baseMembers = baseType.GetMembers();

         for (var i = 0; i < baseMembers.Length; i++)
         {
            var baseMember = baseMembers[i];

            if (baseMember is IMethodSymbol baseMethod
               && baseMethod.IsSealed
               && string.Equals(baseMethod.Name, "ToString", StringComparison.Ordinal)
               && baseMethod.Parameters.Length == 0)
            {
               diagnostics.Add(ConflictingMemberRule.Id, fallbackLocation, typeSymbol.Name, "ToString()");
            }

            if (!parameterlessCtorSetsRequired)
            {
               if (baseMember is IPropertySymbol baseProp && baseProp.IsRequired)
               {
                  diagnostics.Add(RequiredNonSecretMemberRule.Id, fallbackLocation, typeSymbol.Name, baseProp.Name);
               }
               else if (baseMember is IFieldSymbol baseField && baseField.IsRequired)
               {
                  diagnostics.Add(RequiredNonSecretMemberRule.Id, fallbackLocation, typeSymbol.Name, baseField.Name);
               }
            }
         }

         baseType = baseType.BaseType;
      }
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
            ? string.Concat(parentSymbol.Name, "-", parentSymbol.Arity.ToString(CultureInfo.InvariantCulture))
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
         sb.Append('+');
      }

      sb.Append(typeName);
      sb.Append(".Secrets.g.cs");

      return sb.ToString();
   }
}
