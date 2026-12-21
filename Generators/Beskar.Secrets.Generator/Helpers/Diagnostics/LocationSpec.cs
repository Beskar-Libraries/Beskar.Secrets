using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Text;

namespace Beskar.Secrets.Generator.Helpers.Diagnostics;

internal readonly record struct LocationSpec(
   string FilePath,
   TextSpan TextSpan,
   LinePositionSpan LineSpan)
{
   public static LocationSpec? FromLocation(Location? location)
   {
      if (location is null || !location.IsInSource)
      {
         return null;
      }

      var mapped = location.GetLineSpan();

      return new LocationSpec(
         mapped.Path,
         location.SourceSpan,
         mapped.Span);
   }

   public Location ToLocation()
      => Location.Create(FilePath, TextSpan, LineSpan);
}
