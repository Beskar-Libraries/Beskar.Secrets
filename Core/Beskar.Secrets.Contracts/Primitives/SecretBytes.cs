using System.Diagnostics;
using System.Security.Cryptography;

namespace Beskar.Secrets.Contracts.Primitives;

/// <summary>
/// Stack-only read-only view over sensitive bytes that prevents accidental stringification and enforces constant-time comparisons.
/// </summary>
[DebuggerDisplay("[REDACTED ({Length} bytes)]")]
public readonly ref struct SecretBytes
{
   private readonly ReadOnlySpan<byte> _bytes;

   /// <summary>Initializes a view over sensitive byte data.</summary>
   public SecretBytes(ReadOnlySpan<byte> bytes)
   {
      _bytes = bytes;
   }

   /// <summary>Gets the number of secret bytes.</summary>
   public int Length => _bytes.Length;

   /// <summary>Gets a value indicating whether the secret view is empty.</summary>
   public bool IsEmpty => _bytes.IsEmpty;

   /// <summary>Gets the underlying read-only span for cryptographic consumption.</summary>
   public ReadOnlySpan<byte> DangerousGetSpan() => _bytes;

   /// <summary>Performs a constant-time equality comparison against another byte span.</summary>
   public bool FixedTimeEquals(ReadOnlySpan<byte> other)
      => CryptographicOperations.FixedTimeEquals(_bytes, other);

   /// <summary>Performs a constant-time equality comparison against another <see cref="SecretBytes"/> view.</summary>
   public bool FixedTimeEquals(SecretBytes other)
      => CryptographicOperations.FixedTimeEquals(_bytes, other._bytes);

   /// <summary>Always returns a redacted placeholder to prevent accidental logging leaks.</summary>
   public override string ToString() => "[REDACTED]";
}
