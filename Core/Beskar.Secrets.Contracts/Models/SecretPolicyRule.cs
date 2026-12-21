using Beskar.Secrets.Contracts.Enums;

namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Immutable path-glob policy rule evaluated by <see cref="SecretAccessPolicy"/>.
/// Supports exact paths (<c>"payments/stripe"</c>), single-segment wildcards (<c>"payments/*"</c>),
/// and recursive subtree wildcards (<c>"payments/**"</c> or <c>"**"</c>).
/// </summary>
public readonly record struct SecretPolicyRule(
   SecretPolicyEffect Effect,
   string PathPattern,
   SecretPermission Permissions)
{
   /// <summary>Creates an <see cref="SecretPolicyEffect.Allow"/> rule.</summary>
   public static SecretPolicyRule Allow(string pathPattern, SecretPermission permissions)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(pathPattern);
      return new(SecretPolicyEffect.Allow, pathPattern, permissions);
   }

   /// <summary>Creates a <see cref="SecretPolicyEffect.Deny"/> rule.</summary>
   public static SecretPolicyRule Deny(string pathPattern, SecretPermission permissions)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(pathPattern);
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

      if (pattern.SequenceEqual("**".AsSpan()))
      {
         return true;
      }

      if (pattern.EndsWith("/**".AsSpan(), StringComparison.Ordinal))
      {
         var prefix = pattern[..^3];
         return path.SequenceEqual(prefix)
            || (path.StartsWith(prefix, StringComparison.Ordinal) && path.Length > prefix.Length && path[prefix.Length] == '/');
      }

      if (pattern.EndsWith("/*".AsSpan(), StringComparison.Ordinal))
      {
         var prefix = pattern[..^2];

         if (!path.StartsWith(prefix, StringComparison.Ordinal) || path.Length <= prefix.Length + 1 || path[prefix.Length] != '/')
         {
            return false;
         }

         var remainder = path[(prefix.Length + 1)..];
         return remainder.IndexOf('/') < 0;
      }

      if (pattern.SequenceEqual("*".AsSpan()))
      {
         return path.IndexOf('/') < 0;
      }

      return path.SequenceEqual(pattern);
   }
}
