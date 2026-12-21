using System.Buffers;
using System.Buffers.Text;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.KeyProviders.Interfaces;

namespace Beskar.Secrets.KeyProviders.Protocols;

/// <summary>
/// NativeAOT <see cref="IHttpKmsProtocol"/> targeting AWS KMS JSON-RPC (<c>TrentService.Encrypt</c> and <c>TrentService.Decrypt</c>).
/// Pair with an AWS SigV4 request signer delegate on <see cref="Providers.HttpKmsKeyWrappingProvider"/>.
/// </summary>
public sealed class AwsKmsRestProtocol : IHttpKmsProtocol
{
   private static readonly JsonWriterOptions JsonOptions = new()
   {
      Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
   };

   private readonly Uri _kmsEndpoint;
   private readonly string _keyId;

   /// <summary>Initializes a new <see cref="AwsKmsRestProtocol"/>.</summary>
   public AwsKmsRestProtocol(Uri kmsEndpoint, string keyId, bool allowInsecureHttp = false)
   {
      KmsUriValidation.ValidateEndpointUri(kmsEndpoint, allowInsecureHttp, nameof(kmsEndpoint));
      ArgumentException.ThrowIfNullOrWhiteSpace(keyId);

      _kmsEndpoint = kmsEndpoint;
      _keyId = keyId;
   }

   /// <inheritdoc />
   public HttpRequestMessage CreateWrapRequest(ReadOnlySpan<byte> plaintextKey)
   {
      var b64Len = Base64.GetMaxEncodedToUtf8Length(plaintextKey.Length);
      using var b64Owner = b64Len > 128 ? new SpanOwner<byte>(b64Len, clearArray: true) : default;
      var b64 = b64Len <= 128 ? stackalloc byte[b64Len] : b64Owner.Span;

      try
      {
         Base64.EncodeToUtf8(plaintextKey, b64, out _, out var written);
         using var buffer = new ZeroingBufferWriter(written + (_keyId.Length * 2) + 64);

         using (var json = new Utf8JsonWriter(buffer, JsonOptions))
         {
            json.WriteStartObject();
            json.WriteString("KeyId"u8, _keyId);
            json.WriteString("Plaintext"u8, b64[..written]);
            json.WriteEndObject();
         }

         var payload = buffer.WrittenSpan.ToArray();
         var request = new HttpRequestMessage(HttpMethod.Post, _kmsEndpoint)
         {
            Content = new ZeroingByteArrayContent(payload)
         };

         request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/x-amz-json-1.1");
         request.Headers.TryAddWithoutValidation("X-Amz-Target", "TrentService.Encrypt");
         return request;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(b64);
      }
   }

   /// <inheritdoc />
   public Result<byte[], SecretError> ParseWrapResponse(ReadOnlySpan<byte> responseBody)
   {
      try
      {
         var reader = new Utf8JsonReader(responseBody);

         if (!TrySeekRootProperty(ref reader, "CiphertextBlob"u8) || reader.TokenType != JsonTokenType.String)
         {
            return new(SecretError.CorruptedData("AWS KMS Encrypt response missing CiphertextBlob."));
         }

         var blob = reader.GetBytesFromBase64();

         if (blob.Length == 0)
         {
            return new(SecretError.CorruptedData("AWS KMS Encrypt response returned empty CiphertextBlob."));
         }

         return new(blob);
      }
      catch (Exception ex) when (ex is JsonException or FormatException)
      {
         return new(SecretError.CorruptedData("Failed to parse AWS KMS Encrypt response."));
      }
   }

   /// <inheritdoc />
   public HttpRequestMessage CreateUnwrapRequest(ReadOnlySpan<byte> wrappedKeyBlob)
   {
      var b64Len = Base64.GetMaxEncodedToUtf8Length(wrappedKeyBlob.Length);
      Span<byte> b64 = b64Len <= 512 ? stackalloc byte[b64Len] : new byte[b64Len];

      Base64.EncodeToUtf8(wrappedKeyBlob, b64, out _, out var written);
      var buffer = new ArrayBufferWriter<byte>(written + (_keyId.Length * 2) + 64);

      using (var json = new Utf8JsonWriter(buffer, JsonOptions))
      {
         json.WriteStartObject();
         json.WriteString("KeyId"u8, _keyId);
         json.WriteString("CiphertextBlob"u8, b64[..written]);
         json.WriteEndObject();
      }

      var request = new HttpRequestMessage(HttpMethod.Post, _kmsEndpoint)
      {
         Content = new ByteArrayContent(buffer.WrittenSpan.ToArray())
      };

      request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/x-amz-json-1.1");
      request.Headers.TryAddWithoutValidation("X-Amz-Target", "TrentService.Decrypt");
      return request;
   }

   /// <inheritdoc />
   public Result<SecretLease, SecretError> ParseUnwrapResponse(ReadOnlySpan<byte> responseBody)
   {
      try
      {
         var reader = new Utf8JsonReader(responseBody);

         if (!TrySeekRootProperty(ref reader, "Plaintext"u8) || reader.TokenType != JsonTokenType.String)
         {
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "AWS KMS Decrypt response missing Plaintext."));
         }

         if (!reader.ValueIsEscaped)
         {
            var valueSpan = reader.ValueSpan;

            if (valueSpan.IsEmpty)
            {
               return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "AWS KMS Decrypt response returned empty Plaintext."));
            }

            var maxDecoded = Base64.GetMaxDecodedFromUtf8Length(valueSpan.Length);
            using var decodedOwner = new SpanOwner<byte>(maxDecoded, clearArray: true);

            try
            {
               var status = Base64.DecodeFromUtf8(valueSpan, decodedOwner.Span, out _, out var written);

               if (status != OperationStatus.Done || written == 0)
               {
                  return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Failed to base64-decode AWS KMS Decrypt response."));
               }

               return new(SecretLease.CopyFrom(decodedOwner.Span[..written]));
            }
            finally
            {
               CryptographicOperations.ZeroMemory(decodedOwner.Span);
            }
         }

         var fallback = reader.GetBytesFromBase64();

         if (fallback.Length == 0)
         {
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "AWS KMS Decrypt response returned empty Plaintext."));
         }

         try
         {
            return new(SecretLease.CopyFrom(fallback));
         }
         finally
         {
            CryptographicOperations.ZeroMemory(fallback);
         }
      }
      catch (Exception ex) when (ex is JsonException or FormatException)
      {
         return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Failed to parse AWS KMS Decrypt response."));
      }
   }

   private static bool TrySeekRootProperty(ref Utf8JsonReader reader, ReadOnlySpan<byte> propertyNameUtf8)
   {
      if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
      {
         return false;
      }

      while (reader.Read())
      {
         if (reader.TokenType == JsonTokenType.EndObject || reader.TokenType != JsonTokenType.PropertyName)
         {
            return false;
         }

         var isTarget = reader.ValueTextEquals(propertyNameUtf8);

         if (!reader.Read())
         {
            return false;
         }

         if (isTarget)
         {
            return true;
         }

         reader.Skip();
      }

      return false;
   }
}
