using Beskar.Secrets.Generator.Helpers.Diagnostics;
using Beskar.Secrets.Generator.Models;
using Beskar.Secrets.Generator.Rendering;
using Microsoft.CodeAnalysis;

namespace Beskar.Secrets.Generator;

public sealed partial class SecretsGenerator
{
   private static void RenderSection(SourceProductionContext context, MaybeSpec<SecretSectionSpec> maybeSpec)
   {
      context.DispatchDiagnostics(DiagnosticsMap, maybeSpec);

      if (!maybeSpec.HasValue)
      {
         return;
      }

      var spec = maybeSpec.Value;
      var renderer = new SecretSectionRenderer(context, spec);

      renderer.Render(spec.HintName);
   }
}
