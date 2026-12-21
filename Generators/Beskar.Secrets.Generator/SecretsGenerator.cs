using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Beskar.Secrets.Generator;

/// <summary>
/// Roslyn incremental source generator for strongly-typed, zero-reflection <c>[SecretSection]</c>
/// binders with compile-time diagnostics, redacted logging, and deterministic <see cref="IDisposable"/> zeroing.
/// </summary>
[Generator(LanguageNames.CSharp)]
public sealed partial class SecretsGenerator : IIncrementalGenerator
{
   internal const string GeneratorName = "Beskar.Secrets.Generator";
   internal const string GeneratorVersion = "11.0.0";

   /// <summary>Registers the incremental syntax pipeline for <c>[SecretSection]</c> declarations.</summary>
   public void Initialize(IncrementalGeneratorInitializationContext context)
   {
      var sections = context.SyntaxProvider
         .ForAttributeWithMetadataName(
            SecretSectionAttributeMetadataName,
            static (node, _) => node is TypeDeclarationSyntax,
            TransformSection)
         .WithTrackingName("SecretSections");

      context.RegisterSourceOutput(sections, RenderSection);
   }
}
