using System.Collections.ObjectModel;
using Beskar.Secrets.Contracts.Enums;

namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Least-privilege, fail-closed access policy evaluated with explicit deny-overrides-allow semantics.
/// </summary>
public sealed class SecretAccessPolicy
{
   private readonly SecretPolicyRule[] _rules;
   private readonly ReadOnlyCollection<SecretPolicyRule> _readOnlyRules;

   /// <summary>Initializes a new <see cref="SecretAccessPolicy"/> for a named service or principal.</summary>
   public SecretAccessPolicy(string principalName, IEnumerable<SecretPolicyRule> rules)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(principalName);
      ArgumentNullException.ThrowIfNull(rules);

      SecretPolicyRule[] materialized = [.. rules];

      for (var i = 0; i < materialized.Length; i++)
      {
         if (!materialized[i].Effect.IsFastDefined())
         {
            throw new ArgumentException("Policy rule has an undefined effect.", nameof(rules));
         }

         SecretPolicyRule.ValidatePattern(materialized[i].PathPattern, nameof(rules));
      }

      PrincipalName = principalName;
      _rules = materialized;
      _readOnlyRules = Array.AsReadOnly(materialized);
   }

   /// <summary>Gets the logical principal or service identity bound to this policy.</summary>
   public string PrincipalName { get; }

   /// <summary>Gets the immutable list of rules evaluated by this policy.</summary>
   public IReadOnlyList<SecretPolicyRule> Rules => _readOnlyRules;

   /// <summary>
   /// Evaluates whether <paramref name="permission"/> is permitted on <paramref name="secretPath"/>.
   /// Returns <see langword="false"/> unless explicitly allowed and not matched by any deny rule.
   /// </summary>
   public bool IsAllowed(ReadOnlySpan<char> secretPath, SecretPermission permission)
   {
      if (permission == SecretPermission.None || secretPath.IsEmpty)
      {
         return false;
      }

      var allowedPermissions = SecretPermission.None;

      for (var i = 0; i < _rules.Length; i++)
      {
         var rule = _rules[i];
         var matchedPermissions = rule.Permissions & permission;

         if (matchedPermissions == SecretPermission.None)
         {
            continue;
         }

         if (!rule.MatchesPath(secretPath))
         {
            continue;
         }

         if (rule.Effect == SecretPolicyEffect.Deny)
         {
            return false;
         }

         if (rule.Effect == SecretPolicyEffect.Allow)
         {
            allowedPermissions |= matchedPermissions;
         }
      }

      return (allowedPermissions & permission) == permission;
   }
}
