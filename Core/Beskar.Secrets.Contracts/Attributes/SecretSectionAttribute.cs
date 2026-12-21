namespace Beskar.Secrets.Contracts.Attributes;

/// <summary>
/// Marks a partial class as a compile-time generated secret configuration binder.
/// The source generator emits a NativeAOT-safe <c>LoadAsync</c> and <c>ReloadAsync</c> loader,
/// redacted <c>ToString</c>, and deterministic <see cref="IDisposable"/> zeroing for every
/// <see cref="Primitives.SecretLease"/> property.
/// </summary>
[AttributeUsage(AttributeTargets.Class, AllowMultiple = false, Inherited = false)]
public sealed class SecretSectionAttribute : Attribute
{
   /// <summary>Initializes a new <see cref="SecretSectionAttribute"/> with an optional vault key prefix.</summary>
   /// <param name="prefix">Logical prefix prepended to secret names (for example, <c>"payments"</c>).</param>
   public SecretSectionAttribute(string prefix = "")
   {
      Prefix = prefix ?? string.Empty;
   }

   /// <summary>Gets the logical prefix prepended to secret keys in this section.</summary>
   public string Prefix { get; }
}
