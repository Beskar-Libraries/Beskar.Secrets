using System.Globalization;
using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.KeyProviders.Interfaces;

namespace Beskar.Secrets.KeyProviders.Providers;

/// <summary>
/// Generic NativeAOT HTTP <see cref="IKeyWrappingProvider"/> delegating wire serialization to an
/// <see cref="IHttpKmsProtocol"/> (Vault Transit, Azure Key Vault, AWS KMS, or custom HSM proxy)
/// and request authentication to an optional async authenticator delegate.
/// </summary>
public sealed class HttpKmsKeyWrappingProvider : IKeyWrappingProvider
{
   private readonly HttpClient _httpClient;
   private readonly IHttpKmsProtocol _protocol;
   private readonly Func<HttpRequestMessage, CancellationToken, ValueTask>? _authenticateRequest;

   /// <summary>Initializes a new <see cref="HttpKmsKeyWrappingProvider"/>.</summary>
   public HttpKmsKeyWrappingProvider(
      HttpClient httpClient,
      IHttpKmsProtocol protocol,
      Func<HttpRequestMessage, CancellationToken, ValueTask>? authenticateRequest = null)
   {
      ArgumentNullException.ThrowIfNull(httpClient);
      ArgumentNullException.ThrowIfNull(protocol);

      _httpClient = httpClient;
      _protocol = protocol;
      _authenticateRequest = authenticateRequest;
   }

   /// <inheritdoc />
   public async ValueTask<Result<byte[], SecretError>> WrapKeyAsync(
      ReadOnlyMemory<byte> plaintextKey,
      CancellationToken ct = default)
   {
      if (plaintextKey.IsEmpty)
      {
         return new(SecretError.InvalidArgument("Plaintext key must not be empty."));
      }

      using var request = _protocol.CreateWrapRequest(plaintextKey.Span);

      if (_authenticateRequest is not null)
      {
         await _authenticateRequest(request, ct).ConfigureAwait(false);
      }

      using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);

      if (!response.IsSuccessStatusCode)
      {
         SecretMetrics.RecordAuthFailure("kms_wrap_http_error");
         return new(SecretError.AuthenticationFailed(
            $"Remote KMS wrap request failed with HTTP {((int)response.StatusCode).ToString(CultureInfo.InvariantCulture)}."));
      }

      var body = await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
      return _protocol.ParseWrapResponse(body);
   }

   /// <inheritdoc />
   public async ValueTask<Result<SecretLease, SecretError>> UnwrapKeyAsync(
      ReadOnlyMemory<byte> wrappedKeyBlob,
      CancellationToken ct = default)
   {
      if (wrappedKeyBlob.IsEmpty)
      {
         return new(SecretError.InvalidArgument("Wrapped key blob must not be empty."));
      }

      using var request = _protocol.CreateUnwrapRequest(wrappedKeyBlob.Span);

      if (_authenticateRequest is not null)
      {
         await _authenticateRequest(request, ct).ConfigureAwait(false);
      }

      using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);

      if (!response.IsSuccessStatusCode)
      {
         SecretMetrics.RecordAuthFailure("kms_unwrap_http_error");
         return new(SecretError.Create(
            SecretErrorCode.InvalidUnsealKey,
            $"Remote KMS unwrap request failed with HTTP {((int)response.StatusCode).ToString(CultureInfo.InvariantCulture)}."));
      }

      var body = await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);

      try
      {
         return _protocol.ParseUnwrapResponse(body);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(body);
      }
   }
}
