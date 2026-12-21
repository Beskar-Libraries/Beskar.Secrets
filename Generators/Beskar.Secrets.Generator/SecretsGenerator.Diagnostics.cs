using Microsoft.CodeAnalysis;

namespace Beskar.Secrets.Generator;

public sealed partial class SecretsGenerator
{
   private const string DiagnosticsCategory = "Beskar.Secrets";

   internal static readonly DiagnosticDescriptor MustBePartialRule = new(
      id: "BSKSEC001",
      title: "Secret section class must be partial",
      messageFormat: "Type '{0}' decorated with [SecretSection] must be declared partial",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidPropertyTypeRule = new(
      id: "BSKSEC002",
      title: "Secret property must use SecretLease",
      messageFormat: "Property '{0}' decorated with [SecretProperty] must have type Beskar.Secrets.Contracts.Primitives.SecretLease",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor PropertyMissingSetterRule = new(
      id: "BSKSEC003",
      title: "Secret property must be assignable",
      messageFormat: "Property '{0}' decorated with [SecretProperty] must be a non-static property with a setter or init accessor",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor EmptySecretNameRule = new(
      id: "BSKSEC004",
      title: "Secret property name must not be empty",
      messageFormat: "Property '{0}' decorated with [SecretProperty] must specify a non-empty secret name",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor EnclosingTypeMustBePartialRule = new(
      id: "BSKSEC005",
      title: "Enclosing type of nested secret section must be partial",
      messageFormat: "Enclosing type '{0}' of nested [SecretSection] '{1}' must be declared partial",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor DuplicateSecretPathRule = new(
      id: "BSKSEC006",
      title: "Duplicate secret path binding",
      messageFormat: "Secret path '{0}' is bound more than once in secret section '{1}'",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor UnsupportedSectionTypeRule = new(
      id: "BSKSEC007",
      title: "Unsupported secret section type declaration",
      messageFormat: "Type '{0}' decorated with [SecretSection] must be a non-static, non-abstract, non-generic class with a parameterless constructor",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor OptionalPropertyMustBeNullableRule = new(
      id: "BSKSEC008",
      title: "Optional secret property must be nullable",
      messageFormat: "Optional property '{0}' decorated with [SecretProperty(Required = false)] must be declared nullable (SecretLease?)",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor FileLocalTypeNotSupportedRule = new(
      id: "BSKSEC009",
      title: "File-local types are not supported by [SecretSection]",
      messageFormat: "Type '{0}' cannot use the 'file' modifier because [SecretSection] generates a separate partial source file",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidSecretPathRule = new(
      id: "BSKSEC010",
      title: "Invalid secret path segment",
      messageFormat: "Secret path '{0}' on property '{1}' contains an empty or whitespace-only path segment",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor RequiredNonSecretMemberRule = new(
      id: "BSKSEC011",
      title: "Required non-secret member cannot be initialized",
      messageFormat: "Type '{0}' declares required non-secret member '{1}' which cannot be initialized by generated LoadAsync",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor ConflictingMemberRule = new(
      id: "BSKSEC012",
      title: "Member conflicts with generated secret section member",
      messageFormat: "Type '{0}' declares or inherits member '{1}' which conflicts with generated [SecretSection] members",
      category: DiagnosticsCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly Dictionary<string, DiagnosticDescriptor> DiagnosticsMap = new(StringComparer.Ordinal)
   {
      [MustBePartialRule.Id] = MustBePartialRule,
      [InvalidPropertyTypeRule.Id] = InvalidPropertyTypeRule,
      [PropertyMissingSetterRule.Id] = PropertyMissingSetterRule,
      [EmptySecretNameRule.Id] = EmptySecretNameRule,
      [EnclosingTypeMustBePartialRule.Id] = EnclosingTypeMustBePartialRule,
      [DuplicateSecretPathRule.Id] = DuplicateSecretPathRule,
      [UnsupportedSectionTypeRule.Id] = UnsupportedSectionTypeRule,
      [OptionalPropertyMustBeNullableRule.Id] = OptionalPropertyMustBeNullableRule,
      [FileLocalTypeNotSupportedRule.Id] = FileLocalTypeNotSupportedRule,
      [InvalidSecretPathRule.Id] = InvalidSecretPathRule,
      [RequiredNonSecretMemberRule.Id] = RequiredNonSecretMemberRule,
      [ConflictingMemberRule.Id] = ConflictingMemberRule
   };
}
