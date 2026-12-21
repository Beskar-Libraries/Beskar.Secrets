using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.KeyProviders.Interfaces;

/// <summary>
/// Pluggable NativeAOT, zero-reflection HTTP wire protocol for external Cloud KMS and Vault Transit wrapping authorities.
/// </summary>
public interface IHttpKmsProtocol
{
   /// <summary>Builds the HTTP request that wraps <paramref name="plaintextKey"/> on the remote KMS.</summary>
   public HttpRequestMessage CreateWrapRequest(ReadOnlySpan<byte> plaintextKey);

   /// <summary>Parses the wrapped key blob from a successful remote KMS wrap response.</summary>
   public Result<byte[], SecretError> ParseWrapResponse(ReadOnlySpan<byte> responseBody);

   /// <summary>Builds the HTTP request that unwraps <paramref name="wrappedKeyBlob"/> on the remote KMS.</summary>
   public HttpRequestMessage CreateUnwrapRequest(ReadOnlySpan<byte> wrappedKeyBlob);

   /// <summary>Parses the plaintext root key from a successful remote KMS unwrap response into a disposable <see cref="SecretLease"/>.</summary>
   public Result<SecretLease, SecretError> ParseUnwrapResponse(ReadOnlySpan<byte> responseBody);
}
