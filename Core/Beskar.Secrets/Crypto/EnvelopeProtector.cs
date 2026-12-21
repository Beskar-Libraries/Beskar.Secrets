using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Buffers;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Memory.Writers;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Keys;

namespace Beskar.Secrets.Crypto;

/// <summary>
/// Enterprise zero-allocation envelope encryption engine (<c>BSKE</c> v2).
/// Wraps an ephemeral 256-bit DEK using an HKDF-SHA256 salt-stretched per-envelope KEK wrapping key
/// (eliminating the 2^32 AEAD nonce birthday bound on long-lived KEKs), binds separate KEK and payload
/// algorithms to allow seamless cross-algorithm rotation via <see cref="Rewrap"/>, and authenticates
/// payloads with caller-supplied AAD.
/// </summary>
public sealed class EnvelopeProtector
{
   internal const uint EnvelopeMagic = 0x42534B45;
   internal const byte CurrentFormatVersion = 2;
   internal const int WrapSaltSizeBytes = 16;

   private const int PrefixBeforeKeyNameBytes = 9;

   private const int FixedTailHeaderBytes =
      4 +
      WrapSaltSizeBytes +
      AeadCipher.NonceSizeBytes +
      AeadCipher.KeySizeBytes +
      AeadCipher.TagSizeBytes +
      AeadCipher.NonceSizeBytes +
      AeadCipher.TagSizeBytes +
      4;

   private readonly IKeyRing _keyRing;
   private readonly TimeProvider _timeProvider;
   private readonly ISecretAuditSink _auditSink;

   /// <summary>Initializes a new <see cref="EnvelopeProtector"/> backed by the specified key ring.</summary>
   public EnvelopeProtector(
      IKeyRing keyRing,
      TimeProvider? timeProvider = null,
      ISecretAuditSink? auditSink = null)
   {
      ArgumentNullException.ThrowIfNull(keyRing);

      _keyRing = keyRing;
      _timeProvider = timeProvider ?? TimeProvider.System;
      _auditSink = auditSink ?? NullSecretAuditSink.Instance;
   }

   /// <summary>Computes the exact binary envelope byte length for a given key name and plaintext length.</summary>
   public static int GetEnvelopeLength(string keyName, int plaintextLength)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
      ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);

      var keyNameBytes = Encoding.UTF8.GetByteCount(keyName);
      return checked(PrefixBeforeKeyNameBytes + keyNameBytes + FixedTailHeaderBytes + plaintextLength);
   }

   /// <summary>
   /// Encrypts <paramref name="plaintext"/> into a self-describing <c>BSKE</c> v2 binary envelope written to <paramref name="destination"/>
   /// with zero heap allocations on common key name and AAD sizes.
   /// </summary>
   public Result<int, SecretError> Encrypt(
      string keyName,
      ReadOnlySpan<byte> plaintext,
      Span<byte> destination,
      ReadOnlySpan<byte> associatedData = default)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      var keyNameByteCount = Encoding.UTF8.GetByteCount(keyName);

      if (keyNameByteCount > ushort.MaxValue)
      {
         return new(SecretError.InvalidArgument("Key name exceeds maximum wire length."));
      }

      int requiredLength;

      try
      {
         requiredLength = checked(PrefixBeforeKeyNameBytes + keyNameByteCount + FixedTailHeaderBytes + plaintext.Length);
      }
      catch (OverflowException)
      {
         return new(SecretError.InvalidArgument("Envelope byte length exceeds maximum buffer size."));
      }

      if (destination.Length < requiredLength)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Destination buffer is too small for envelope."));
      }

      Span<byte> rootKek = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> wrapKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> dek = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> wrapSalt = stackalloc byte[WrapSaltSizeBytes];
      Span<byte> kekNonce = stackalloc byte[AeadCipher.NonceSizeBytes];
      Span<byte> payloadNonce = stackalloc byte[AeadCipher.NonceSizeBytes];
      Span<byte> wrappedDek = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> dekTag = stackalloc byte[AeadCipher.TagSizeBytes];
      Span<byte> payloadTag = stackalloc byte[AeadCipher.TagSizeBytes];
      Span<byte> keyNameBytes = keyNameByteCount <= 256 ? stackalloc byte[keyNameByteCount] : new byte[keyNameByteCount];

      try
      {
         var keyResult = _keyRing.ExportPrimaryKey(keyName, KeyPurpose.EnvelopeEncryption, rootKek);

         if (keyResult.Failed)
         {
            SecretMetrics.RecordEncryption("unknown", succeeded: false);
            return new(keyResult.Error);
         }

         var keyInfo = keyResult.Success;
         Encoding.UTF8.GetBytes(keyName, keyNameBytes);

         RandomNumberGenerator.Fill(dek);
         RandomNumberGenerator.Fill(wrapSalt);
         RandomNumberGenerator.Fill(kekNonce);
         RandomNumberGenerator.Fill(payloadNonce);

         var kekAadLength = BuildKekAadLength(keyNameByteCount);
         Span<byte> kekAad = kekAadLength <= 256 ? stackalloc byte[kekAadLength] : new byte[kekAadLength];
         WriteKekAad(kekAad, keyInfo.Algorithm, keyNameBytes, keyInfo.Version);

         KeyDerivation.DeriveSubkey(rootKek, wrapSalt, kekAad, wrapKey);

         var wrapResult = AeadCipher.Encrypt(keyInfo.Algorithm, wrapKey, kekNonce, dek, wrappedDek, dekTag, kekAad);

         if (wrapResult.Failed)
         {
            SecretMetrics.RecordEncryption(keyInfo.Algorithm.ToFastString(), succeeded: false);
            return new(wrapResult.Error);
         }

         var payloadAadLength = BuildPayloadAadLength(keyNameByteCount, associatedData.Length);
         Span<byte> payloadAadStack = stackalloc byte[256];
         using var payloadAadOwner = payloadAadLength <= 256
            ? new SpanOwner<byte>(payloadAadStack[..payloadAadLength])
            : new SpanOwner<byte>(payloadAadLength, clearArray: false);

         WritePayloadAad(payloadAadOwner.Span, keyInfo.Algorithm, keyNameBytes, payloadNonce, associatedData);

         var headerLength = PrefixBeforeKeyNameBytes + keyNameByteCount + FixedTailHeaderBytes;
         var ciphertextSlice = destination.Slice(headerLength, plaintext.Length);
         var encResult = AeadCipher.Encrypt(keyInfo.Algorithm, dek, payloadNonce, plaintext, ciphertextSlice, payloadTag, payloadAadOwner.Span);

         if (encResult.Failed)
         {
            SecretMetrics.RecordEncryption(keyInfo.Algorithm.ToFastString(), succeeded: false);
            return new(encResult.Error);
         }

         WriteEnvelopeHeader(
            destination[..headerLength],
            keyInfo.Algorithm,
            keyInfo.Algorithm,
            keyNameBytes,
            keyInfo.Version,
            wrapSalt,
            kekNonce,
            wrappedDek,
            dekTag,
            payloadNonce,
            payloadTag,
            plaintext.Length);

         SecretMetrics.RecordEncryption(keyInfo.Algorithm.ToFastString(), succeeded: true);
         EmitAudit(SecretAuditAction.EnvelopeEncrypted, keyName, keyInfo.Version, succeeded: true);

         return new(requiredLength);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(rootKek);
         CryptographicOperations.ZeroMemory(wrapKey);
         CryptographicOperations.ZeroMemory(dek);
      }
   }

   /// <summary>Encrypts <paramref name="plaintext"/> directly into an <see cref="IBufferWriter{T}"/> without intermediate heap arrays.</summary>
   public Result<int, SecretError> Encrypt(
      string keyName,
      ReadOnlySpan<byte> plaintext,
      IBufferWriter<byte> writer,
      ReadOnlySpan<byte> associatedData = default)
   {
      ArgumentNullException.ThrowIfNull(writer);

      var lengthResult = TryComputeEnvelopeLength(keyName, plaintext.Length);

      if (lengthResult.Failed)
      {
         return new(lengthResult.Error);
      }

      var buffer = writer.GetSpan(lengthResult.Success);
      var result = Encrypt(keyName, plaintext, buffer, associatedData);

      if (result.IsSuccess)
      {
         writer.Advance(result.Success);
      }

      return result;
   }

   /// <summary>Encrypts <paramref name="plaintext"/> and returns the binary envelope as a byte array.</summary>
   public Result<byte[], SecretError> EncryptToArray(
      string keyName,
      ReadOnlySpan<byte> plaintext,
      ReadOnlySpan<byte> associatedData = default)
   {
      var lengthResult = TryComputeEnvelopeLength(keyName, plaintext.Length);

      if (lengthResult.Failed)
      {
         return new(lengthResult.Error);
      }

      var output = new byte[lengthResult.Success];
      var result = Encrypt(keyName, plaintext, output, associatedData);

      if (result.Failed)
      {
         return new(result.Error);
      }

      return new(output);
   }

   /// <summary>
   /// Authenticates and decrypts an envelope into <paramref name="destination"/> with zero heap allocations
   /// on common key name and AAD sizes, returning the plaintext byte count.
   /// </summary>
   public Result<int, SecretError> Decrypt(
      ReadOnlySpan<byte> envelope,
      Span<byte> destination,
      ReadOnlySpan<byte> associatedData = default)
   {
      var parseResult = ParseEnvelopeRaw(
         envelope,
         out var kekAlgorithm,
         out var payloadAlgorithm,
         out var keyNameBytes,
         out var keyVersion,
         out var wrapSalt,
         out var kekNonce,
         out var wrappedDek,
         out var dekTag,
         out var payloadNonce,
         out var payloadTag,
         out _,
         out var ciphertext);

      if (parseResult.Failed)
      {
         SecretMetrics.RecordDecryption("unknown", succeeded: false);
         return new(parseResult.Error);
      }

      if (destination.Length < ciphertext.Length)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Plaintext destination buffer is too small."));
      }

      var maxCharCount = Encoding.UTF8.GetMaxCharCount(keyNameBytes.Length);
      Span<char> keyNameCharsStack = stackalloc char[128];
      using var keyNameCharsOwner = maxCharCount <= 128
         ? new SpanOwner<char>(keyNameCharsStack[..maxCharCount])
         : new SpanOwner<char>(maxCharCount, clearArray: false);

      var keyNameCharCount = Encoding.UTF8.GetChars(keyNameBytes, keyNameCharsOwner.Span);
      var keyNameChars = keyNameCharsOwner.Span[..keyNameCharCount];

      Span<byte> rootKek = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> wrapKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> dek = stackalloc byte[AeadCipher.KeySizeBytes];

      try
      {
         var keyResult = _keyRing.ExportKeyVersion(keyNameChars, keyVersion, KeyPurpose.EnvelopeEncryption, rootKek);

         if (keyResult.Failed)
         {
            SecretMetrics.RecordDecryption(payloadAlgorithm.ToFastString(), succeeded: false);
            return new(keyResult.Error);
         }

         if (keyResult.Success.Algorithm != kekAlgorithm)
         {
            SecretMetrics.RecordDecryption(payloadAlgorithm.ToFastString(), succeeded: false);
            SecretMetrics.RecordAuthFailure("kek_alg_mismatch");
            EmitAudit(SecretAuditAction.AccessDenied, keyResult.Success.KeyName, keyVersion, succeeded: false, SecretErrorCode.AuthenticationFailed);
            return new(SecretError.AuthenticationFailed("Envelope KEK algorithm does not match the referenced key version."));
         }

         var resolvedKeyName = keyResult.Success.KeyName;
         var kekAadLength = BuildKekAadLength(keyNameBytes.Length);
         Span<byte> kekAad = kekAadLength <= 256 ? stackalloc byte[kekAadLength] : new byte[kekAadLength];
         WriteKekAad(kekAad, kekAlgorithm, keyNameBytes, keyVersion);

         KeyDerivation.DeriveSubkey(rootKek, wrapSalt, kekAad, wrapKey);

         var unwrapResult = AeadCipher.Decrypt(kekAlgorithm, wrapKey, kekNonce, wrappedDek, dekTag, dek, kekAad);

         if (unwrapResult.Failed)
         {
            SecretMetrics.RecordDecryption(payloadAlgorithm.ToFastString(), succeeded: false);
            SecretMetrics.RecordAuthFailure("dek_unwrap");
            EmitAudit(SecretAuditAction.AccessDenied, resolvedKeyName, keyVersion, succeeded: false, unwrapResult.Error.Code);
            return new(unwrapResult.Error);
         }

         var payloadAadLength = BuildPayloadAadLength(keyNameBytes.Length, associatedData.Length);
         Span<byte> payloadAadStack = stackalloc byte[256];
         using var payloadAadOwner = payloadAadLength <= 256
            ? new SpanOwner<byte>(payloadAadStack[..payloadAadLength])
            : new SpanOwner<byte>(payloadAadLength, clearArray: false);

         WritePayloadAad(payloadAadOwner.Span, payloadAlgorithm, keyNameBytes, payloadNonce, associatedData);

         var decResult = AeadCipher.Decrypt(payloadAlgorithm, dek, payloadNonce, ciphertext, payloadTag, destination, payloadAadOwner.Span);

         if (decResult.Failed)
         {
            SecretMetrics.RecordDecryption(payloadAlgorithm.ToFastString(), succeeded: false);
            SecretMetrics.RecordAuthFailure("payload_aead");
            EmitAudit(SecretAuditAction.AccessDenied, resolvedKeyName, keyVersion, succeeded: false, decResult.Error.Code);
            return new(decResult.Error);
         }

         SecretMetrics.RecordDecryption(payloadAlgorithm.ToFastString(), succeeded: true);
         EmitAudit(SecretAuditAction.EnvelopeDecrypted, resolvedKeyName, keyVersion, succeeded: true);

         return new(ciphertext.Length);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(rootKek);
         CryptographicOperations.ZeroMemory(wrapKey);
         CryptographicOperations.ZeroMemory(dek);
      }
   }

   /// <summary>Authenticates and decrypts an envelope into a redacted, disposable <see cref="SecretLease"/>.</summary>
   public Result<SecretLease, SecretError> DecryptToLease(
      ReadOnlySpan<byte> envelope,
      ReadOnlySpan<byte> associatedData = default)
   {
      var parseResult = ParseEnvelopeRaw(
         envelope,
         out _,
         out _,
         out _,
         out _,
         out _,
         out _,
         out _,
         out _,
         out _,
         out _,
         out _,
         out var ciphertext);

      if (parseResult.Failed)
      {
         return new(parseResult.Error);
      }

      using var owner = new SpanOwner<byte>(ciphertext.Length, clearArray: true);

      try
      {
         var decResult = Decrypt(envelope, owner.Span, associatedData);

         if (decResult.Failed)
         {
            return new(decResult.Error);
         }

         return new(SecretLease.CopyFrom(owner.Span[..decResult.Success]));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(owner.Span);
      }
   }

   /// <summary>
   /// Re-wraps an envelope's 32-byte DEK under the key family's current active primary KEK version
   /// (including across cipher algorithm transitions such as AES-256-GCM to ChaCha20-Poly1305)
   /// without decrypting or re-encrypting the payload ciphertext.
   /// </summary>
   public Result<int, SecretError> Rewrap(
      ReadOnlySpan<byte> envelope,
      Span<byte> destination)
   {
      var parseResult = ParseEnvelopeRaw(
         envelope,
         out var oldKekAlgorithm,
         out var payloadAlgorithm,
         out var keyNameBytes,
         out var oldKeyVersion,
         out var oldWrapSalt,
         out var oldKekNonce,
         out var oldWrappedDek,
         out var oldDekTag,
         out var payloadNonce,
         out var payloadTag,
         out var headerLength,
         out var ciphertext);

      if (parseResult.Failed)
      {
         SecretMetrics.RecordRewrap(succeeded: false);
         return new(parseResult.Error);
      }

      if (destination.Length < envelope.Length)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Destination buffer is too small for re-wrapped envelope."));
      }

      var keyName = Encoding.UTF8.GetString(keyNameBytes);

      Span<byte> oldRootKek = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> oldWrapKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> newRootKek = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> newWrapKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> dek = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> newWrapSalt = stackalloc byte[WrapSaltSizeBytes];
      Span<byte> newKekNonce = stackalloc byte[AeadCipher.NonceSizeBytes];
      Span<byte> newWrappedDek = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> newDekTag = stackalloc byte[AeadCipher.TagSizeBytes];

      try
      {
         var oldKeyResult = _keyRing.ExportKeyVersion(keyName, oldKeyVersion, KeyPurpose.EnvelopeEncryption, oldRootKek);

         if (oldKeyResult.Failed)
         {
            SecretMetrics.RecordRewrap(succeeded: false);
            return new(oldKeyResult.Error);
         }

         if (oldKeyResult.Success.Algorithm != oldKekAlgorithm)
         {
            SecretMetrics.RecordRewrap(succeeded: false);
            SecretMetrics.RecordAuthFailure("rewrap_alg_mismatch");
            return new(SecretError.AuthenticationFailed("Envelope KEK algorithm does not match the referenced key version."));
         }

         var newKeyResult = _keyRing.ExportPrimaryKey(keyName, KeyPurpose.EnvelopeEncryption, newRootKek);

         if (newKeyResult.Failed)
         {
            SecretMetrics.RecordRewrap(succeeded: false);
            return new(newKeyResult.Error);
         }

         var newKeyInfo = newKeyResult.Success;

         var kekAadLength = BuildKekAadLength(keyNameBytes.Length);
         Span<byte> oldKekAad = kekAadLength <= 256 ? stackalloc byte[kekAadLength] : new byte[kekAadLength];
         WriteKekAad(oldKekAad, oldKekAlgorithm, keyNameBytes, oldKeyVersion);

         KeyDerivation.DeriveSubkey(oldRootKek, oldWrapSalt, oldKekAad, oldWrapKey);

         var unwrapResult = AeadCipher.Decrypt(oldKekAlgorithm, oldWrapKey, oldKekNonce, oldWrappedDek, oldDekTag, dek, oldKekAad);

         if (unwrapResult.Failed)
         {
            SecretMetrics.RecordRewrap(succeeded: false);
            SecretMetrics.RecordAuthFailure("rewrap_unwrap");
            return new(unwrapResult.Error);
         }

         RandomNumberGenerator.Fill(newWrapSalt);
         RandomNumberGenerator.Fill(newKekNonce);

         Span<byte> newKekAad = kekAadLength <= 256 ? stackalloc byte[kekAadLength] : new byte[kekAadLength];
         WriteKekAad(newKekAad, newKeyInfo.Algorithm, keyNameBytes, newKeyInfo.Version);

         KeyDerivation.DeriveSubkey(newRootKek, newWrapSalt, newKekAad, newWrapKey);

         var wrapResult = AeadCipher.Encrypt(newKeyInfo.Algorithm, newWrapKey, newKekNonce, dek, newWrappedDek, newDekTag, newKekAad);

         if (wrapResult.Failed)
         {
            SecretMetrics.RecordRewrap(succeeded: false);
            return new(wrapResult.Error);
         }

         Span<byte> savedPayloadNonce = stackalloc byte[AeadCipher.NonceSizeBytes];
         Span<byte> savedPayloadTag = stackalloc byte[AeadCipher.TagSizeBytes];
         Span<byte> savedKeyNameBytes = keyNameBytes.Length <= 256 ? stackalloc byte[keyNameBytes.Length] : new byte[keyNameBytes.Length];

         payloadNonce.CopyTo(savedPayloadNonce);
         payloadTag.CopyTo(savedPayloadTag);
         keyNameBytes.CopyTo(savedKeyNameBytes);

         ciphertext.CopyTo(destination.Slice(headerLength, ciphertext.Length));

         WriteEnvelopeHeader(
            destination[..headerLength],
            newKeyInfo.Algorithm,
            payloadAlgorithm,
            savedKeyNameBytes,
            newKeyInfo.Version,
            newWrapSalt,
            newKekNonce,
            newWrappedDek,
            newDekTag,
            savedPayloadNonce,
            savedPayloadTag,
            ciphertext.Length);

         SecretMetrics.RecordRewrap(succeeded: true);
         EmitAudit(SecretAuditAction.EnvelopeRewrapped, keyName, newKeyInfo.Version, succeeded: true);

         return new(envelope.Length);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(oldRootKek);
         CryptographicOperations.ZeroMemory(oldWrapKey);
         CryptographicOperations.ZeroMemory(newRootKek);
         CryptographicOperations.ZeroMemory(newWrapKey);
         CryptographicOperations.ZeroMemory(dek);
      }
   }

   /// <summary>Re-wraps an envelope's DEK under the active primary KEK version and returns the updated envelope array.</summary>
   public Result<byte[], SecretError> RewrapToArray(ReadOnlySpan<byte> envelope)
   {
      var output = new byte[envelope.Length];
      var result = Rewrap(envelope, output);

      if (result.Failed)
      {
         return new(result.Error);
      }

      return new(output);
   }

   /// <summary>Inspects an envelope header without performing decryption.</summary>
   public static Result<EnvelopeHeader, SecretError> InspectHeader(ReadOnlySpan<byte> envelope)
   {
      var parseResult = ParseEnvelopeRaw(
         envelope,
         out var kekAlgorithm,
         out var payloadAlgorithm,
         out var keyNameBytes,
         out var keyVersion,
         out _,
         out _,
         out _,
         out _,
         out _,
         out _,
         out var headerLength,
         out var ciphertext);

      if (parseResult.Failed)
      {
         return new(parseResult.Error);
      }

      var keyName = Encoding.UTF8.GetString(keyNameBytes);
      return new(new EnvelopeHeader(CurrentFormatVersion, kekAlgorithm, payloadAlgorithm, keyName, keyVersion, headerLength, ciphertext.Length));
   }

   /// <summary>Returns <see langword="true"/> when the envelope's KEK version is older than the key ring's current primary version.</summary>
   public bool NeedsRewrap(ReadOnlySpan<byte> envelope)
   {
      var headerResult = InspectHeader(envelope);

      if (headerResult.Failed)
      {
         return false;
      }

      return _keyRing.NeedsRewrap(headerResult.Success.KeyName, headerResult.Success.KeyVersion);
   }

   private static int BuildKekAadLength(int keyNameBytesLength) => 4 + 1 + 1 + keyNameBytesLength + 4 + 3;

   private static void WriteKekAad(
      Span<byte> destination,
      CipherAlgorithm algorithm,
      ReadOnlySpan<byte> keyNameBytes,
      uint keyVersion)
   {
      BinaryPrimitives.WriteUInt32BigEndian(destination[0..4], EnvelopeMagic);
      destination[4] = CurrentFormatVersion;
      destination[5] = (byte)algorithm;
      keyNameBytes.CopyTo(destination.Slice(6, keyNameBytes.Length));
      var offset = 6 + keyNameBytes.Length;
      BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset, 4), keyVersion);
      offset += 4;
      destination[offset] = (byte)'d';
      destination[offset + 1] = (byte)'e';
      destination[offset + 2] = (byte)'k';
   }

   private static void WriteEnvelopeHeader(
      Span<byte> destination,
      CipherAlgorithm kekAlgorithm,
      CipherAlgorithm payloadAlgorithm,
      ReadOnlySpan<byte> keyNameBytes,
      uint keyVersion,
      ReadOnlySpan<byte> wrapSalt,
      ReadOnlySpan<byte> kekNonce,
      ReadOnlySpan<byte> wrappedDek,
      ReadOnlySpan<byte> dekTag,
      ReadOnlySpan<byte> payloadNonce,
      ReadOnlySpan<byte> payloadTag,
      int ciphertextLength)
   {
      using var writer = new ByteWriter(destination);
      writer.WriteBigEndian(EnvelopeMagic);
      writer.WriteByte(CurrentFormatVersion);
      writer.WriteByte((byte)kekAlgorithm);
      writer.WriteByte((byte)payloadAlgorithm);
      writer.WriteBigEndian((ushort)keyNameBytes.Length);
      writer.WriteBytes(keyNameBytes);
      writer.WriteBigEndian(keyVersion);
      writer.WriteBytes(wrapSalt);
      writer.WriteBytes(kekNonce);
      writer.WriteBytes(wrappedDek);
      writer.WriteBytes(dekTag);
      writer.WriteBytes(payloadNonce);
      writer.WriteBytes(payloadTag);
      writer.WriteBigEndian(ciphertextLength);
   }

   private static Result<int, SecretError> TryComputeEnvelopeLength(string keyName, int plaintextLength)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      var keyNameByteCount = Encoding.UTF8.GetByteCount(keyName);

      if (keyNameByteCount > ushort.MaxValue)
      {
         return new(SecretError.InvalidArgument("Key name exceeds maximum wire length."));
      }

      try
      {
         return new(checked(PrefixBeforeKeyNameBytes + keyNameByteCount + FixedTailHeaderBytes + plaintextLength));
      }
      catch (OverflowException)
      {
         return new(SecretError.InvalidArgument("Envelope byte length exceeds maximum buffer size."));
      }
   }

   private static int BuildPayloadAadLength(int keyNameBytesLength, int callerAadLength)
      => checked(4 + 1 + 1 + 2 + keyNameBytesLength + AeadCipher.NonceSizeBytes + 4 + callerAadLength);

   private static void WritePayloadAad(
      Span<byte> destination,
      CipherAlgorithm payloadAlgorithm,
      ReadOnlySpan<byte> keyNameBytes,
      ReadOnlySpan<byte> payloadNonce,
      ReadOnlySpan<byte> callerAad)
   {
      BinaryPrimitives.WriteUInt32BigEndian(destination[0..4], EnvelopeMagic);
      destination[4] = CurrentFormatVersion;
      destination[5] = (byte)payloadAlgorithm;
      BinaryPrimitives.WriteUInt16BigEndian(destination[6..8], (ushort)keyNameBytes.Length);

      var offset = 8;
      keyNameBytes.CopyTo(destination.Slice(offset, keyNameBytes.Length));
      offset += keyNameBytes.Length;

      payloadNonce.CopyTo(destination.Slice(offset, AeadCipher.NonceSizeBytes));
      offset += AeadCipher.NonceSizeBytes;

      BinaryPrimitives.WriteInt32BigEndian(destination.Slice(offset, 4), callerAad.Length);
      offset += 4;

      if (!callerAad.IsEmpty)
      {
         callerAad.CopyTo(destination.Slice(offset, callerAad.Length));
      }
   }

   private static VoidResult<SecretError> ParseEnvelopeRaw(
      ReadOnlySpan<byte> envelope,
      out CipherAlgorithm kekAlgorithm,
      out CipherAlgorithm payloadAlgorithm,
      out ReadOnlySpan<byte> keyNameBytes,
      out uint keyVersion,
      out ReadOnlySpan<byte> wrapSalt,
      out ReadOnlySpan<byte> kekNonce,
      out ReadOnlySpan<byte> wrappedDek,
      out ReadOnlySpan<byte> dekTag,
      out ReadOnlySpan<byte> payloadNonce,
      out ReadOnlySpan<byte> payloadTag,
      out int headerLength,
      out ReadOnlySpan<byte> ciphertext)
   {
      kekAlgorithm = default;
      payloadAlgorithm = default;
      keyNameBytes = default;
      keyVersion = 0;
      wrapSalt = default;
      kekNonce = default;
      wrappedDek = default;
      dekTag = default;
      payloadNonce = default;
      payloadTag = default;
      headerLength = 0;
      ciphertext = default;

      if (envelope.Length < PrefixBeforeKeyNameBytes + FixedTailHeaderBytes)
      {
         return new(SecretError.Create(SecretErrorCode.InvalidEnvelope, "Envelope is shorter than minimum header size."));
      }

      var reader = new ByteReader(envelope);
      var magic = reader.ReadBigEndian<uint>();

      if (magic != EnvelopeMagic)
      {
         return new(SecretError.Create(SecretErrorCode.InvalidEnvelope, "Invalid envelope magic bytes."));
      }

      var formatVersion = reader.ReadByte();

      if (formatVersion != CurrentFormatVersion)
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedVersion,
            $"Unsupported envelope format version {formatVersion.ToString(CultureInfo.InvariantCulture)}."));
      }

      kekAlgorithm = (CipherAlgorithm)reader.ReadByte();
      payloadAlgorithm = (CipherAlgorithm)reader.ReadByte();

      if (!kekAlgorithm.IsFastDefined() || !payloadAlgorithm.IsFastDefined())
      {
         return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unknown cipher algorithm in envelope."));
      }

      var keyNameLen = reader.ReadBigEndian<ushort>();

      if (keyNameLen == 0 || reader.BytesRemaining < keyNameLen + FixedTailHeaderBytes)
      {
         return new(SecretError.Create(SecretErrorCode.InvalidEnvelope, "Truncated envelope header."));
      }

      keyNameBytes = reader.ReadBytes(keyNameLen);
      keyVersion = reader.ReadBigEndian<uint>();
      wrapSalt = reader.ReadBytes(WrapSaltSizeBytes);
      kekNonce = reader.ReadBytes(AeadCipher.NonceSizeBytes);
      wrappedDek = reader.ReadBytes(AeadCipher.KeySizeBytes);
      dekTag = reader.ReadBytes(AeadCipher.TagSizeBytes);
      payloadNonce = reader.ReadBytes(AeadCipher.NonceSizeBytes);
      payloadTag = reader.ReadBytes(AeadCipher.TagSizeBytes);
      var ciphertextLength = reader.ReadBigEndian<int>();

      if (ciphertextLength < 0 || reader.BytesRemaining != ciphertextLength)
      {
         return new(SecretError.Create(SecretErrorCode.InvalidEnvelope, "Envelope payload length mismatch."));
      }

      headerLength = reader.Position;
      ciphertext = envelope.Slice(headerLength, ciphertextLength);

      return new();
   }

   private void EmitAudit(
      SecretAuditAction action,
      string target,
      uint version,
      bool succeeded,
      SecretErrorCode errorCode = SecretErrorCode.None)
   {
      var auditEvent = new SecretAuditEvent(
         _timeProvider.GetUtcNow(),
         action,
         target,
         version,
         succeeded,
         errorCode);

      _auditSink.Record(in auditEvent);
   }
}
