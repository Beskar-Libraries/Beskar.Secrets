using System.Globalization;
using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.KeyProviders.Interfaces;
using Beskar.Secrets.KeyProviders.Protocols;

namespace Beskar.Secrets.KeyProviders.Providers;

/// <summary>
/// Generic NativeAOT HTTP <see cref="IKeyWrappingProvider"/> delegating wire serialization to an
/// <see cref="IHttpKmsProtocol"/> (Vault Transit, Azure Key Vault, AWS KMS, or custom HSM proxy)
/// and request authentication to an optional async authenticator delegate.
/// </summary>
public sealed class HttpKmsKeyWrappingProvider : IKeyWrappingProvider
{
   private const int MaxResponseBodyBytes = 64 * 1024;
   private const int ReadChunkSize = 4096;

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

   /// <summary>Creates a hardened <see cref="SocketsHttpHandler"/> with automatic HTTP redirects disabled to prevent plaintext key and auth header leakage.</summary>
   public static SocketsHttpHandler CreateHardenedHttpHandler()
      => new()
      {
         AllowAutoRedirect = false
      };

   /// <inheritdoc />
   public async ValueTask<Result<byte[], SecretError>> WrapKeyAsync(
      ReadOnlyMemory<byte> plaintextKey,
      CancellationToken ct = default)
   {
      if (plaintextKey.IsEmpty)
      {
         return new(SecretError.InvalidArgument("Plaintext key must not be empty."));
      }

      HttpRequestMessage request;

      try
      {
         request = _protocol.CreateWrapRequest(plaintextKey.Span);
      }
      catch (FormatException ex)
      {
         return new(SecretError.CorruptedData(ex.Message));
      }

      using (request)
      {
         var initialUri = request.RequestUri;

         if (_authenticateRequest is not null)
         {
            try
            {
               await _authenticateRequest(request, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
               SecretMetrics.RecordAuthFailure("kms_wrap_auth_delegate");
               return new(SecretError.AuthenticationFailed($"Remote KMS request authentication failed: {ex.Message}"));
            }
         }

         HttpResponseMessage response;

         try
         {
            response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
         }
         catch (HttpRequestException ex)
         {
            return new(SecretError.StorageFailure($"Remote KMS wrap request failed: {ex.Message}"));
         }
         catch (OperationCanceledException) when (!ct.IsCancellationRequested)
         {
            return new(SecretError.StorageFailure("Remote KMS wrap request timed out."));
         }

         using (response)
         {
            if (IsRedirectResponse(response, initialUri))
            {
               SecretMetrics.RecordAuthFailure("kms_wrap_redirect_blocked");
               return new(SecretError.AuthenticationFailed("Remote KMS wrap request was redirected; redirects are disallowed to protect plaintext key material."));
            }

            if (!response.IsSuccessStatusCode)
            {
               SecretMetrics.RecordAuthFailure("kms_wrap_http_error");
               return new(SecretError.AuthenticationFailed(
                  $"Remote KMS wrap request failed with HTTP {((int)response.StatusCode).ToString(CultureInfo.InvariantCulture)}."));
            }

            using var bodyWriter = new ZeroingBufferWriter(512);
            var readResult = await ReadBoundedResponseAsync(response.Content, bodyWriter, ct).ConfigureAwait(false);

            if (readResult.Failed)
            {
               return new(readResult.Error);
            }

            return _protocol.ParseWrapResponse(bodyWriter.WrittenSpan);
         }
      }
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

      HttpRequestMessage request;

      try
      {
         request = _protocol.CreateUnwrapRequest(wrappedKeyBlob.Span);
      }
      catch (FormatException ex)
      {
         return new(SecretError.CorruptedData(ex.Message));
      }

      using (request)
      {
         var initialUri = request.RequestUri;

         if (_authenticateRequest is not null)
         {
            try
            {
               await _authenticateRequest(request, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
               SecretMetrics.RecordAuthFailure("kms_unwrap_auth_delegate");
               return new(SecretError.AuthenticationFailed($"Remote KMS request authentication failed: {ex.Message}"));
            }
         }

         HttpResponseMessage response;

         try
         {
            response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
         }
         catch (HttpRequestException ex)
         {
            return new(SecretError.StorageFailure($"Remote KMS unwrap request failed: {ex.Message}"));
         }
         catch (OperationCanceledException) when (!ct.IsCancellationRequested)
         {
            return new(SecretError.StorageFailure("Remote KMS unwrap request timed out."));
         }

         using (response)
         {
            if (IsRedirectResponse(response, initialUri))
            {
               SecretMetrics.RecordAuthFailure("kms_unwrap_redirect_blocked");
               return new(SecretError.AuthenticationFailed("Remote KMS unwrap request was redirected; redirects are disallowed to protect credentials and key material."));
            }

            if (!response.IsSuccessStatusCode)
            {
               SecretMetrics.RecordAuthFailure("kms_unwrap_http_error");
               return new(SecretError.Create(
                  SecretErrorCode.InvalidUnsealKey,
                  $"Remote KMS unwrap request failed with HTTP {((int)response.StatusCode).ToString(CultureInfo.InvariantCulture)}."));
            }

            using var bodyWriter = new ZeroingBufferWriter(512);
            var readResult = await ReadBoundedResponseAsync(response.Content, bodyWriter, ct).ConfigureAwait(false);

            if (readResult.Failed)
            {
               return new(readResult.Error);
            }

            return _protocol.ParseUnwrapResponse(bodyWriter.WrittenSpan);
         }
      }
   }

   private static bool IsRedirectResponse(HttpResponseMessage response, Uri? initialUri)
   {
      var code = (int)response.StatusCode;

      if (code is >= 300 and < 400)
      {
         return true;
      }

      var finalUri = response.RequestMessage?.RequestUri;

      if (initialUri is null || finalUri is null)
      {
         return false;
      }

      return !string.Equals(initialUri.Scheme, finalUri.Scheme, StringComparison.OrdinalIgnoreCase)
         || !string.Equals(initialUri.Host, finalUri.Host, StringComparison.OrdinalIgnoreCase)
         || initialUri.Port != finalUri.Port;
   }

   private static async ValueTask<VoidResult<SecretError>> ReadBoundedResponseAsync(
      HttpContent content,
      ZeroingBufferWriter writer,
      CancellationToken ct)
   {
      if (content.Headers.ContentLength is > MaxResponseBodyBytes)
      {
         return new(SecretError.CorruptedData("Remote KMS response exceeds maximum supported size."));
      }

      try
      {
         await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
         var totalRead = 0;

         while (true)
         {
            var remainingAllowed = MaxResponseBodyBytes - totalRead;
            var toRequest = Math.Min(ReadChunkSize, remainingAllowed + 1);
            var mem = writer.GetMemory(toRequest)[..toRequest];
            var bytesRead = await stream.ReadAsync(mem, ct).ConfigureAwait(false);

            if (bytesRead == 0)
            {
               return new();
            }

            writer.Advance(bytesRead);
            totalRead += bytesRead;

            if (totalRead > MaxResponseBodyBytes)
            {
               return new(SecretError.CorruptedData("Remote KMS response exceeds maximum supported size."));
            }
         }
      }
      catch (HttpRequestException ex)
      {
         return new(SecretError.StorageFailure($"Failed reading remote KMS response: {ex.Message}"));
      }
      catch (IOException ex)
      {
         return new(SecretError.StorageFailure($"Failed reading remote KMS response: {ex.Message}"));
      }
      catch (OperationCanceledException) when (!ct.IsCancellationRequested)
      {
         return new(SecretError.StorageFailure("Timed out reading remote KMS response."));
      }
   }
}
