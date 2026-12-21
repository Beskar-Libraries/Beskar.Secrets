using System.Buffers;
using System.Buffers.Text;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.KeyProviders.Interfaces;

namespace Beskar.Secrets.KeyProviders.Protocols;

/// <summary>
/// NativeAOT <see cref="IHttpKmsProtocol"/> targeting HashiCorp Vault Transit Engine
/// (<c>/v1/{mount}/encrypt/{keyName}</c> and <c>/v1/{mount}/decrypt/{keyName}</c>).
/// </summary>
public sealed class VaultTransitKmsProtocol : IHttpKmsProtocol
{
   private readonly Uri _encryptUri;
   private readonly Uri _decryptUri;

   /// <summary>Initializes a new <see cref="VaultTransitKmsProtocol"/>.</summary>
   public VaultTransitKmsProtocol(Uri vaultBaseAddress, string keyName, string transitMount = "transit")
   {
      ArgumentNullException.ThrowIfNull(vaultBaseAddress);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
      ArgumentException.ThrowIfNullOrWhiteSpace(transitMount);

      var baseStr = vaultBaseAddress.ToString().TrimEnd('/');
      var mount = transitMount.Trim('/');
      var escapedKey = Uri.EscapeDataString(keyName);

      _encryptUri = new Uri($"{baseStr}/v1/{mount}/encrypt/{escapedKey}");
      _decryptUri = new Uri($"{baseStr}/v1/{mount}/decrypt/{escapedKey}");
   }

   /// <inheritdoc />
   public HttpRequestMessage CreateWrapRequest(ReadOnlySpan<byte> plaintextKey)
   {
      var base64Len = Base64.GetMaxEncodedToUtf8Length(plaintextKey.Length);
      Span<byte> b64 = base64Len <= 128 ? stackalloc byte[base64Len] : new byte[base64Len];

      try
      {
         Base64.EncodeToUtf8(plaintextKey, b64, out _, out var written);
         var rented = ArrayPool<byte>.Shared.Rent(written + 32);

         try
         {
            using var ms = new MemoryStream(rented, writable: true);

            using (var json = new Utf8JsonWriter(ms))
            {
               json.WriteStartObject();
               json.WriteString("plaintext"u8, b64[..written]);
               json.WriteEndObject();
            }

            var payload = rented.AsSpan(0, (int)ms.Position).ToArray();
            var request = new HttpRequestMessage(HttpMethod.Post, _encryptUri)
            {
               Content = new ZeroingByteArrayContent(payload)
            };

            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            return request;
         }
         finally
         {
            CryptographicOperations.ZeroMemory(rented);
            ArrayPool<byte>.Shared.Return(rented);
         }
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

         if (!TrySeekDataProperty(ref reader, "ciphertext"u8) || reader.TokenType != JsonTokenType.String)
         {
            return new(SecretError.CorruptedData("Vault Transit encrypt response missing data.ciphertext."));
         }

         var ciphertext = reader.GetString();

         if (string.IsNullOrEmpty(ciphertext))
         {
            return new(SecretError.CorruptedData("Vault Transit encrypt response returned empty data.ciphertext."));
         }

         return new(Encoding.UTF8.GetBytes(ciphertext));
      }
      catch (JsonException)
      {
         return new(SecretError.CorruptedData("Failed to parse Vault Transit encrypt response."));
      }
   }

   /// <inheritdoc />
   public HttpRequestMessage CreateUnwrapRequest(ReadOnlySpan<byte> wrappedKeyBlob)
   {
      var buffer = new ArrayBufferWriter<byte>(wrappedKeyBlob.Length + 32);

      using (var json = new Utf8JsonWriter(buffer))
      {
         json.WriteStartObject();
         json.WriteString("ciphertext"u8, wrappedKeyBlob);
         json.WriteEndObject();
      }

      var request = new HttpRequestMessage(HttpMethod.Post, _decryptUri)
      {
         Content = new ByteArrayContent(buffer.WrittenSpan.ToArray())
      };

      request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
      return request;
   }

   /// <inheritdoc />
   public Result<SecretLease, SecretError> ParseUnwrapResponse(ReadOnlySpan<byte> responseBody)
   {
      try
      {
         var reader = new Utf8JsonReader(responseBody);

         if (!TrySeekDataProperty(ref reader, "plaintext"u8) || reader.TokenType != JsonTokenType.String)
         {
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Vault Transit decrypt response missing data.plaintext."));
         }

         if (!reader.ValueIsEscaped)
         {
            var valueSpan = reader.ValueSpan;

            if (valueSpan.IsEmpty)
            {
               return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Vault Transit decrypt response returned empty data.plaintext."));
            }

            var maxDecoded = Base64.GetMaxDecodedFromUtf8Length(valueSpan.Length);
            using var decodedOwner = new SpanOwner<byte>(maxDecoded, clearArray: true);

            try
            {
               var status = Base64.DecodeFromUtf8(valueSpan, decodedOwner.Span, out _, out var written);

               if (status != OperationStatus.Done || written == 0)
               {
                  return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Failed to base64-decode Vault Transit decrypt response."));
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
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Vault Transit decrypt response returned empty data.plaintext."));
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
         return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Failed to decode Vault Transit decrypt response."));
      }
   }

   private static bool TrySeekDataProperty(ref Utf8JsonReader reader, ReadOnlySpan<byte> innerPropertyUtf8)
   {
      if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
      {
         return false;
      }

      while (reader.Read())
      {
         if (reader.TokenType == JsonTokenType.EndObject)
         {
            return false;
         }

         if (reader.TokenType != JsonTokenType.PropertyName)
         {
            return false;
         }

         var isData = reader.ValueTextEquals("data"u8);

         if (!reader.Read())
         {
            return false;
         }

         if (!isData)
         {
            reader.Skip();
            continue;
         }

         if (reader.TokenType != JsonTokenType.StartObject)
         {
            return false;
         }

         while (reader.Read())
         {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
               return false;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
               return false;
            }

            var isTarget = reader.ValueTextEquals(innerPropertyUtf8);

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
      }

      return false;
   }
}
