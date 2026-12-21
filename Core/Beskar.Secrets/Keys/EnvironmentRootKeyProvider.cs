using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Keys;

/// <summary>
/// Loads a 256-bit Base64/Base64Url bootstrap root key from an environment variable, optionally scrubbing
/// the variable from the current process environment immediately after loading.
/// </summary>
public sealed class EnvironmentRootKeyProvider : IRootKeyProvider
{
   private readonly string _variableName;
   private readonly bool _scrubAfterRead;

   /// <summary>Initializes a new <see cref="EnvironmentRootKeyProvider"/>.</summary>
   public EnvironmentRootKeyProvider(string variableName, bool scrubAfterRead = true)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(variableName);

      _variableName = variableName;
      _scrubAfterRead = scrubAfterRead;
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretLease, SecretError>> LoadRootKeyAsync(CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      var value = Environment.GetEnvironmentVariable(_variableName);

      if (string.IsNullOrWhiteSpace(value))
      {
         return ValueTask.FromResult<Result<SecretLease, SecretError>>(new(SecretError.NotFound(_variableName)));
      }

      var byteCount = Encoding.UTF8.GetByteCount(value);
      var utf8 = byteCount <= 256 ? stackalloc byte[byteCount] : new byte[byteCount];

      try
      {
         Encoding.UTF8.GetBytes(value, utf8);
         var decoded = CredentialFileRootKeyProvider.DecodeBase64KeyBytes(utf8);

         if (decoded.IsSuccess && _scrubAfterRead)
         {
            Environment.SetEnvironmentVariable(_variableName, null);
         }

         return ValueTask.FromResult(decoded);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(utf8);
      }
   }
}
