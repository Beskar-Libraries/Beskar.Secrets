using System.Buffers.Text;
using System.Security.Cryptography;

namespace Beskar.Secrets.Contracts.Primitives;

/// <summary>
/// Span-first cryptographic utility extensions for constant-time comparison, zeroing, and URL-safe encoding.
/// </summary>
public static class SecretSpanExtensions
{
   extension(ReadOnlySpan<byte> left)
   {
      /// <summary>Compares two byte spans in constant time to prevent timing side-channels.</summary>
      public bool FixedTimeEquals(ReadOnlySpan<byte> right)
         => CryptographicOperations.FixedTimeEquals(left, right);

      /// <summary>Encodes the span into an unpadded Base64Url string.</summary>
      public string ToBase64UrlString()
         => Base64Url.EncodeToString(left);
   }

   extension(Span<byte> buffer)
   {
      /// <summary>Securely zeroes all bytes in the span using <see cref="CryptographicOperations.ZeroMemory"/>.</summary>
      public void ZeroSecret()
         => CryptographicOperations.ZeroMemory(buffer);
   }
}
