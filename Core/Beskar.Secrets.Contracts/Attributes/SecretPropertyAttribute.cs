namespace Beskar.Secrets.Contracts.Attributes;

/// <summary>
/// Maps a <see cref="Primitives.SecretLease"/> property inside a <see cref="SecretSectionAttribute"/> type
/// to a named secret inside an <see cref="Interfaces.ISecretVault"/>.
/// </summary>
[AttributeUsage(AttributeTargets.Property, AllowMultiple = false, Inherited = false)]
public sealed class SecretPropertyAttribute : Attribute
{
   /// <summary>Initializes a new <see cref="SecretPropertyAttribute"/> for the specified secret key.</summary>
   /// <param name="name">Secret name relative to the enclosing section prefix.</param>
   public SecretPropertyAttribute(string name)
   {
      Name = name;
   }

   /// <summary>Gets the secret name relative to the enclosing section prefix.</summary>
   public string Name { get; }

   /// <summary>Gets or sets whether the secret must exist when loading the section. Defaults to <see langword="true"/>.</summary>
   public bool Required { get; set; } = true;
}
