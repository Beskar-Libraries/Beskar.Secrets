using Beskar.Secrets.Contracts.Enums;

namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Immutable path-glob policy rule evaluated by <see cref="SecretAccessPolicy"/>.
/// Supports exact paths (<c>"payments/stripe"</c>), single-segment wildcards (<c>"payments/*"</c>, <c>"tenants/*/admin"</c>),
/// and recursive subtree wildcards (<c>"payments/**"</c>, <c>"tenants/**/admin"</c>, or <c>"**"</c>).
/// </summary>
public readonly record struct SecretPolicyRule(
   SecretPolicyEffect Effect,
   string PathPattern,
   SecretPermission Permissions)
{
   /// <summary>Creates an <see cref="SecretPolicyEffect.Allow"/> rule.</summary>
   public static SecretPolicyRule Allow(string pathPattern, SecretPermission permissions)
   {
      ValidatePattern(pathPattern, nameof(pathPattern));
      return new(SecretPolicyEffect.Allow, pathPattern, permissions);
   }

   /// <summary>Creates a <see cref="SecretPolicyEffect.Deny"/> rule.</summary>
   public static SecretPolicyRule Deny(string pathPattern, SecretPermission permissions)
   {
      ValidatePattern(pathPattern, nameof(pathPattern));
      return new(SecretPolicyEffect.Deny, pathPattern, permissions);
   }

   /// <summary>Evaluates whether <paramref name="secretPath"/> matches <see cref="PathPattern"/> without regex allocations.</summary>
   public bool MatchesPath(ReadOnlySpan<char> secretPath)
   {
      if (string.IsNullOrWhiteSpace(PathPattern))
      {
         return false;
      }

      var pattern = PathPattern.AsSpan().Trim('/');
      var path = secretPath.Trim('/');

      if (pattern.IsEmpty || path.IsEmpty)
      {
         return false;
      }

      if (ContainsEmptySegment(pattern) || ContainsEmptySegment(path) || !AreWildcardSegmentsValid(pattern))
      {
         return false;
      }

      return MatchSegments(pattern, path);
   }

   internal static void ValidatePattern(string pathPattern, string paramName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(pathPattern, paramName);

      var trimmed = pathPattern.AsSpan().Trim('/');

      if (trimmed.IsEmpty || ContainsEmptySegment(trimmed))
      {
         throw new ArgumentException("Policy rule path pattern must not contain empty path segments.", paramName);
      }

      if (!AreWildcardSegmentsValid(trimmed))
      {
         throw new ArgumentException("Wildcard characters in a policy rule pattern must occupy an entire segment ('*' or '**').", paramName);
      }
   }

   private static bool ContainsEmptySegment(ReadOnlySpan<char> trimmedPath)
      => trimmedPath.IndexOf("//".AsSpan(), StringComparison.Ordinal) >= 0;

   private static bool AreWildcardSegmentsValid(ReadOnlySpan<char> trimmedPattern)
   {
      var pos = 0;

      while (TryReadNextSegment(trimmedPattern, pos, out var seg, out var nextPos))
      {
         if (seg.IndexOf('*') >= 0 && !seg.SequenceEqual("*".AsSpan()) && !seg.SequenceEqual("**".AsSpan()))
         {
            return false;
         }

         pos = nextPos;
      }

      return true;
   }

   private static bool MatchSegments(ReadOnlySpan<char> pattern, ReadOnlySpan<char> path)
   {
      var pPos = 0;
      var sPos = 0;
      var starPPos = -1;
      var starSPos = -1;

      while (true)
      {
         var pHasSeg = TryReadNextSegment(pattern, pPos, out var pSeg, out var pNext);
         var sHasSeg = TryReadNextSegment(path, sPos, out var sSeg, out var sNext);

         if (pHasSeg && pSeg.SequenceEqual("**".AsSpan()))
         {
            starPPos = pNext;
            starSPos = sPos;
            pPos = pNext;
            continue;
         }

         if (pHasSeg && sHasSeg && (pSeg.SequenceEqual("*".AsSpan()) || pSeg.SequenceEqual(sSeg)))
         {
            pPos = pNext;
            sPos = sNext;
            continue;
         }

         if (!pHasSeg && !sHasSeg)
         {
            return true;
         }

         if (starPPos >= 0 && TryReadNextSegment(path, starSPos, out _, out var nextStarS))
         {
            starSPos = nextStarS;
            sPos = starSPos;
            pPos = starPPos;
            continue;
         }

         return false;
      }
   }

   private static bool TryReadNextSegment(
      ReadOnlySpan<char> text,
      int start,
      out ReadOnlySpan<char> segment,
      out int nextStart)
   {
      if (start >= text.Length)
      {
         segment = default;
         nextStart = text.Length + 1;
         return false;
      }

      var remaining = text[start..];
      var slashIndex = remaining.IndexOf('/');

      if (slashIndex < 0)
      {
         segment = remaining;
         nextStart = text.Length + 1;
         return true;
      }

      segment = remaining[..slashIndex];
      nextStart = start + slashIndex + 1;
      return true;
   }
}
