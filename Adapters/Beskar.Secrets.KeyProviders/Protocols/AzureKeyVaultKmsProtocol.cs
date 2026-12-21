using System.Buffers;
using System.Buffers.Text;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.KeyProviders.Interfaces;

namespace Beskar.Secrets.KeyProviders.Protocols;

/// <summary>
/// NativeAOT <see cref="IHttpKmsProtocol"/> targeting Azure Key Vault Key Wrap REST API
/// (<c>/keys/{keyName}/{keyVersion}/wrapkey?api-version=7.4</c> and <c>unwrapkey</c>).
/// </summary>
public sealed class AzureKeyVaultKmsProtocol : IHttpKmsProtocol
{
   private readonly Uri _wrapUri;
   private readonly Uri _unwrapUri;
   private readonly string _algorithm;

   /// <summary>Initializes a new <see cref="AzureKeyVaultKmsProtocol"/>.</summary>
   public AzureKeyVaultKmsProtocol(
      Uri vaultUri,
      string keyName,
      string keyVersion,
      string algorithm = "RSA-OAEP-256",
      string apiVersion = "7.4")
   {
      ArgumentNullException.ThrowIfNull(vaultUri);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyVersion);
      ArgumentException.ThrowIfNullOrWhiteSpace(algorithm);
      ArgumentException.ThrowIfNullOrWhiteSpace(apiVersion);

      var baseStr = vaultUri.ToString().TrimEnd('/');
      var escapedName = Uri.EscapeDataString(keyName);
      var escapedVer = Uri.EscapeDataString(keyVersion);
      var escapedApi = Uri.EscapeDataString(apiVersion);

      _wrapUri = new Uri($"{baseStr}/keys/{escapedName}/{escapedVer}/wrapkey?api-version={escapedApi}");
      _unwrapUri = new Uri($"{baseStr}/keys/{escapedName}/{escapedVer}/unwrapkey?api-version={escapedApi}");
      _algorithm = algorithm;
   }

   /// <inheritdoc />
   public HttpRequestMessage CreateWrapRequest(ReadOnlySpan<byte> plaintextKey)
      => BuildKeyOpRequest(_wrapUri, plaintextKey, zeroPayloadOnDispose: true);

   /// <inheritdoc />
   public Result<byte[], SecretError> ParseWrapResponse(ReadOnlySpan<byte> responseBody)
   {
      try
      {
         var reader = new Utf8JsonReader(responseBody);

         if (!TrySeekRootProperty(ref reader, "value"u8) || reader.TokenType != JsonTokenType.String)
         {
            return new(SecretError.CorruptedData("Azure Key Vault wrapkey response missing 'value'."));
         }

         if (!reader.ValueIsEscaped)
         {
            var valueSpan = reader.ValueSpan;

            if (valueSpan.IsEmpty)
            {
               return new(SecretError.CorruptedData("Azure Key Vault wrapkey response returned empty 'value'."));
            }

            var bytes = Base64Url.DecodeFromUtf8(valueSpan);
            return new(bytes);
         }

         var b64Url = reader.GetString();

         if (string.IsNullOrEmpty(b64Url))
         {
            return new(SecretError.CorruptedData("Azure Key Vault wrapkey response returned empty 'value'."));
         }

         return new(Base64Url.DecodeFromChars(b64Url));
      }
      catch (Exception ex) when (ex is JsonException or FormatException)
      {
         return new(SecretError.CorruptedData("Failed to parse Azure Key Vault wrapkey response."));
      }
   }

   /// <inheritdoc />
   public HttpRequestMessage CreateUnwrapRequest(ReadOnlySpan<byte> wrappedKeyBlob)
      => BuildKeyOpRequest(_unwrapUri, wrappedKeyBlob, zeroPayloadOnDispose: false);

   /// <inheritdoc />
   public Result<SecretLease, SecretError> ParseUnwrapResponse(ReadOnlySpan<byte> responseBody)
   {
      try
      {
         var reader = new Utf8JsonReader(responseBody);

         if (!TrySeekRootProperty(ref reader, "value"u8) || reader.TokenType != JsonTokenType.String)
         {
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Azure Key Vault unwrapkey response missing 'value'."));
         }

         if (!reader.ValueIsEscaped)
         {
            var valueSpan = reader.ValueSpan;

            if (valueSpan.IsEmpty)
            {
               return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Azure Key Vault unwrapkey response returned empty 'value'."));
            }

            var maxDecoded = Base64Url.GetMaxDecodedLength(valueSpan.Length);
            using var decodedOwner = new SpanOwner<byte>(maxDecoded, clearArray: true);

            try
            {
               var written = Base64Url.DecodeFromUtf8(valueSpan, decodedOwner.Span);
               return new(SecretLease.CopyFrom(decodedOwner.Span[..written]));
            }
            finally
            {
               CryptographicOperations.ZeroMemory(decodedOwner.Span);
            }
         }

         var b64Url = reader.GetString();

         if (string.IsNullOrEmpty(b64Url))
         {
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Azure Key Vault unwrapkey response returned empty 'value'."));
         }

         var decoded = Base64Url.DecodeFromChars(b64Url);

         try
         {
            return new(SecretLease.CopyFrom(decoded));
         }
         finally
         {
            CryptographicOperations.ZeroMemory(decoded);
         }
      }
      catch (Exception ex) when (ex is JsonException or FormatException)
      {
         return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Failed to parse Azure Key Vault unwrapkey response."));
      }
   }

   private HttpRequestMessage BuildKeyOpRequest(Uri targetUri, ReadOnlySpan<byte> valueBytes, bool zeroPayloadOnDispose)
   {
      var encodedLen = Base64Url.GetEncodedLength(valueBytes.Length);
      Span<byte> b64Url = encodedLen <= 512 ? stackalloc byte[encodedLen] : new byte[encodedLen];

      try
      {
         Base64Url.EncodeToUtf8(valueBytes, b64Url, out _, out var written);
         var rented = ArrayPool<byte>.Shared.Rent(written + (_algorithm.Length * 6) + 64);

         try
         {
            using var ms = new MemoryStream(rented, writable: true);

            using (var json = new Utf8JsonWriter(ms))
            {
               json.WriteStartObject();
               json.WriteString("alg"u8, _algorithm);
               json.WriteString("value"u8, b64Url[..written]);
               json.WriteEndObject();
            }

            var payload = rented.AsSpan(0, (int)ms.Position).ToArray();
            var request = new HttpRequestMessage(HttpMethod.Post, targetUri)
            {
               Content = zeroPayloadOnDispose ? new ZeroingByteArrayContent(payload) : new ByteArrayContent(payload)
            };

            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            return request;
         }
         finally
         {
            if (zeroPayloadOnDispose)
            {
               CryptographicOperations.ZeroMemory(rented);
            }

            ArrayPool<byte>.Shared.Return(rented);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(b64Url);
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
