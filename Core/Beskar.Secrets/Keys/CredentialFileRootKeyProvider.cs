using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;

namespace Beskar.Secrets.Keys;

/// <summary>
/// Loads a 256-bit bootstrap root key from a raw 32-byte or Base64/Base64Url-encoded file
/// (such as a Kubernetes tmpfs mounted secret or systemd <c>LoadCredential</c> path).
/// </summary>
public sealed class CredentialFileRootKeyProvider : IRootKeyProvider
{
   private const int MaxCredentialFileBytes = 4096;

   private readonly string _filePath;

   /// <summary>Initializes a new <see cref="CredentialFileRootKeyProvider"/> targeting <paramref name="filePath"/>.</summary>
   public CredentialFileRootKeyProvider(string filePath)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
      _filePath = filePath;
   }

   /// <inheritdoc />
   public async ValueTask<Result<SecretLease, SecretError>> LoadRootKeyAsync(CancellationToken ct = default)
   {
      if (!File.Exists(_filePath))
      {
         return new(SecretError.NotFound(_filePath));
      }

      var buffer = new byte[MaxCredentialFileBytes + 1];
      var totalRead = 0;

      try
      {
         await using var stream = new FileStream(
            _filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 512,
            useAsync: true);

         while (totalRead < buffer.Length)
         {
            var read = await stream.ReadAsync(buffer.AsMemory(totalRead, buffer.Length - totalRead), ct).ConfigureAwait(false);

            if (read == 0)
            {
               break;
            }

            totalRead += read;
         }

         if (totalRead > MaxCredentialFileBytes)
         {
            return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, "Credential file exceeds maximum supported root key length."));
         }

         return DecodeKeyBytes(buffer.AsSpan(0, totalRead));
      }
      catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
      {
         return new(SecretError.StorageFailure($"Failed to read credential file '{_filePath}': {ex.Message}"));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(buffer);
      }
   }

   internal static Result<SecretLease, SecretError> DecodeKeyBytes(ReadOnlySpan<byte> raw)
   {
      if (raw.Length == AeadCipher.KeySizeBytes)
      {
         return new(SecretLease.CopyFrom(raw));
      }

      return DecodeBase64KeyBytes(raw, "Bootstrap root key must be 32 raw bytes or a 32-byte Base64/Base64Url string.");
   }

   internal static Result<SecretLease, SecretError> DecodeBase64KeyBytes(
      ReadOnlySpan<byte> raw,
      string errorMessage = "Environment bootstrap root key must be a 32-byte Base64 or Base64Url string.")
   {
      var trimmed = TrimAsciiWhitespace(raw);

      if (trimmed.IsEmpty)
      {
         return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, errorMessage));
      }

      Span<byte> decoded = stackalloc byte[64];

      try
      {
         if (Base64Url.DecodeFromUtf8(trimmed, decoded, out _, out var written) == OperationStatus.Done
            && written == AeadCipher.KeySizeBytes)
         {
            return new(SecretLease.CopyFrom(decoded[..written]));
         }

         if (Base64.DecodeFromUtf8(trimmed, decoded, out _, out written) == OperationStatus.Done
            && written == AeadCipher.KeySizeBytes)
         {
            return new(SecretLease.CopyFrom(decoded[..written]));
         }

         return new(SecretError.Create(SecretErrorCode.InvalidUnsealKey, errorMessage));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(decoded);
      }
   }

   private static ReadOnlySpan<byte> TrimAsciiWhitespace(ReadOnlySpan<byte> input)
   {
      var start = 0;
      var end = input.Length - 1;

      while (start <= end && IsWhitespace(input[start]))
      {
         start++;
      }

      while (end >= start && IsWhitespace(input[end]))
      {
         end--;
      }

      return start > end ? [] : input[start..(end + 1)];
   }

   private static bool IsWhitespace(byte b) => b is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n';
}
