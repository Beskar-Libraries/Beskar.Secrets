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
