using Microsoft.CodeAnalysis;

namespace Beskar.Secrets.Generator.Helpers.Diagnostics;

internal static class SourceProductionContextExtensions
{
   extension(SourceProductionContext context)
   {
      public void DispatchDiagnostics<T>(
         Dictionary<string, DiagnosticDescriptor> descriptors,
         MaybeSpec<T> maybeSpec)
      {
         var diagnostics = maybeSpec.Diagnostics.Array;

         if (diagnostics.Length == 0)
         {
            return;
         }

         for (var i = 0; i < diagnostics.Length; i++)
         {
            var spec = diagnostics[i];

            if (!descriptors.TryGetValue(spec.DiagnosticId, out var descriptor))
            {
               continue;
            }

            var rawArgs = spec.Arguments.Array;
            object[] args = rawArgs.Length == 0 ? [] : new object[rawArgs.Length];

            for (var j = 0; j < rawArgs.Length; j++)
            {
               args[j] = rawArgs[j];
            }

            var location = spec.Location?.ToLocation() ?? Location.None;
            context.ReportDiagnostic(Diagnostic.Create(descriptor, location, args));
         }
      }
   }
}
