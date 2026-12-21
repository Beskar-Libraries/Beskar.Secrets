using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Contracts.Enums;

/// <summary>
/// Evaluation effect of a <see cref="Models.SecretPolicyRule"/>.
/// </summary>
[FastEnum]
public enum SecretPolicyEffect : byte
{
   /// <summary>Grants the specified permissions unless overridden by a matching <see cref="Deny"/> rule.</summary>
   Allow = 1,

   /// <summary>Explicitly denies the specified permissions, taking precedence over all <see cref="Allow"/> rules.</summary>
   Deny = 2
}
