using Microsoft.CodeAnalysis;

namespace Beskar.Secrets.Generator.Helpers.Code;

internal abstract class CodeRenderer(SourceProductionContext context)
{
   private readonly SourceProductionContext _context = context;

   protected abstract string Render();

   public void Render(string fileName)
   {
      _context.CancellationToken.ThrowIfCancellationRequested();
      _context.AddSource(fileName, Render());
   }
}
