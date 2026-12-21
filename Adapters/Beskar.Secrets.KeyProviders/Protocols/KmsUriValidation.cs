using System.Text;

namespace Beskar.Secrets.KeyProviders.Protocols;

internal static class KmsUriValidation
{
   internal static void ValidateEndpointUri(Uri uri, bool allowInsecureHttp, string paramName)
   {
      ArgumentNullException.ThrowIfNull(uri, paramName);

      if (!uri.IsAbsoluteUri)
      {
         throw new ArgumentException("KMS endpoint URI must be an absolute URI.", paramName);
      }

      var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
      var isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);

      if (!isHttps && !(allowInsecureHttp && isHttp))
      {
         throw new ArgumentException(
            "KMS endpoint URI must use HTTPS (or pass allowInsecureHttp: true explicitly for local development).",
            paramName);
      }

      if (!string.IsNullOrEmpty(uri.UserInfo))
      {
         throw new ArgumentException("KMS endpoint URI must not contain embedded user credentials.", paramName);
      }

      if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
      {
         throw new ArgumentException("KMS endpoint base URI must not contain a query string or fragment.", paramName);
      }
   }

   internal static string ValidateAndEscapePathSegment(string value, string paramName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(value, paramName);

      if (value is "." or "..")
      {
         throw new ArgumentException("KMS path segment must not be a relative dot segment.", paramName);
      }

      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         if (ch is '/' or '\\' or '?' or '#' || char.IsControl(ch))
         {
            throw new ArgumentException("KMS path segment contains illegal path, query, fragment, or control characters.", paramName);
         }
      }

      return Uri.EscapeDataString(value);
   }

   internal static string NormalizeAndEscapeMountPath(string transitMount, string paramName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(transitMount, paramName);

      for (var i = 0; i < transitMount.Length; i++)
      {
         var ch = transitMount[i];

         if (ch is '?' or '#' or '\\' || char.IsControl(ch))
         {
            throw new ArgumentException("Vault transit mount path must not contain query, fragment, backslash, or control characters.", paramName);
         }
      }

      var trimmed = transitMount.Trim('/');

      if (trimmed.Length == 0)
      {
         throw new ArgumentException("Vault transit mount path must contain at least one path segment.", paramName);
      }

      var segments = trimmed.Split('/');
      var sb = new StringBuilder(trimmed.Length);

      for (var i = 0; i < segments.Length; i++)
      {
         var segment = segments[i];

         if (string.IsNullOrWhiteSpace(segment) || segment is "." or "..")
         {
            throw new ArgumentException("Vault transit mount path contains an empty or relative path segment.", paramName);
         }

         if (i > 0)
         {
            sb.Append('/');
         }

         sb.Append(Uri.EscapeDataString(segment));
      }

      return sb.ToString();
   }
}
