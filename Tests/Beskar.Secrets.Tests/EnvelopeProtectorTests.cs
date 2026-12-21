using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Tests.Support;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Tests;

public sealed class EnvelopeProtectorTests
{
   [Test]
   [MatrixDataSource]
   public async Task EncryptDecryptRoundtripsAcrossAlgorithmsSizesAndAad(
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm,
      [Matrix(0, 1, 15, 16, 32, 255, 4096)] int payloadLength,
      [Matrix("", "tenant:42", "long-associated-data-payload-exceeding-stackalloc-threshold-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789")] string aadText)
   {
      using var ring = new InMemoryKeyRing();
      await Assert.That(ring.CreateKey("orders", algorithm).IsSuccess).IsTrue();

      var protector = new EnvelopeProtector(ring);
      var plaintext = new byte[payloadLength];
      RandomNumberGenerator.Fill(plaintext);
      var aad = Encoding.UTF8.GetBytes(aadText);

      var encResult = protector.EncryptToArray("orders", plaintext, aad);
      await Assert.That(encResult.IsSuccess).IsTrue();
      var envelope = encResult.Success!;

      await Assert.That(envelope.Length).IsEqualTo(EnvelopeProtector.GetEnvelopeLength("orders", payloadLength));

      var header = EnvelopeProtector.InspectHeader(envelope);
      await Assert.That(header.IsSuccess).IsTrue();
      await Assert.That(header.Success.FormatVersion).IsEqualTo((byte)2);
      await Assert.That(header.Success.KekAlgorithm).IsEqualTo(algorithm);
      await Assert.That(header.Success.PayloadAlgorithm).IsEqualTo(algorithm);
      await Assert.That(header.Success.KeyName).IsEqualTo("orders");
      await Assert.That(header.Success.KeyVersion).IsEqualTo(1u);
      await Assert.That(header.Success.CiphertextLength).IsEqualTo(payloadLength);
      await Assert.That(protector.NeedsRewrap(envelope)).IsFalse();

      using var lease = protector.DecryptToLease(envelope, aad).Success!;
      await Assert.That(lease.AsSpan().SequenceEqual(plaintext)).IsTrue();

      var writer = new ArrayBufferWriter<byte>();
      var writerResult = protector.Encrypt("orders", plaintext, writer, aad);
      await Assert.That(writerResult.IsSuccess).IsTrue();

      var spanOutput = new byte[payloadLength];
      var decSpan = protector.Decrypt(writer.WrittenSpan, spanOutput, aad);
      await Assert.That(decSpan.IsSuccess).IsTrue();
      await Assert.That(decSpan.Success).IsEqualTo(payloadLength);
      await Assert.That(spanOutput.SequenceEqual(plaintext)).IsTrue();
   }

   [Test]
   [Arguments(0, SecretErrorCode.InvalidEnvelope)]
   [Arguments(3, SecretErrorCode.InvalidEnvelope)]
   [Arguments(4, SecretErrorCode.UnsupportedVersion)]
   [Arguments(5, SecretErrorCode.UnsupportedAlgorithm)]
   [Arguments(6, SecretErrorCode.UnsupportedAlgorithm)]
   [Arguments(7, SecretErrorCode.InvalidEnvelope)]
   [Arguments(8, SecretErrorCode.InvalidEnvelope)]
   [Arguments(9, SecretErrorCode.KeyNotFound)]
   [Arguments(15, SecretErrorCode.KeyNotFound)]
   [Arguments(20, SecretErrorCode.AuthenticationFailed)]
   [Arguments(38, SecretErrorCode.AuthenticationFailed)]
   [Arguments(55, SecretErrorCode.AuthenticationFailed)]
   [Arguments(82, SecretErrorCode.AuthenticationFailed)]
   [Arguments(100, SecretErrorCode.AuthenticationFailed)]
   [Arguments(115, SecretErrorCode.AuthenticationFailed)]
   [Arguments(125, SecretErrorCode.InvalidEnvelope)]
   [Arguments(133, SecretErrorCode.AuthenticationFailed)]
   [Arguments(150, SecretErrorCode.AuthenticationFailed)]
   public async Task SingleByteTamperAtEveryEnvelopeWireOffsetFailsClosed(int byteOffset, SecretErrorCode expectedError)
   {
      using var ring = new InMemoryKeyRing();
      ring.CreateKey("orders", CipherAlgorithm.Aes256Gcm);

      var protector = new EnvelopeProtector(ring);
      var aad = "order:99"u8.ToArray();
      var plaintext = new byte[32];
      RandomNumberGenerator.Fill(plaintext);

      var envelope = protector.EncryptToArray("orders", plaintext, aad).Success!;
      var tampered = envelope.ToArray();
      tampered[byteOffset] ^= 0xFF;

      var dec = protector.DecryptToLease(tampered, aad);
      await Assert.That(dec.Failed).IsTrue();
      await Assert.That(dec.Error.Code).IsEqualTo(expectedError);
   }

   [Test]
   [Arguments(0)]
   [Arguments(4)]
   [Arguments(8)]
   [Arguments(50)]
   [Arguments(120)]
   [Arguments(140)]
   public async Task TruncatedAndExtendedEnvelopesFailClosed(int truncatedLength)
   {
      using var ring = new InMemoryKeyRing();
      ring.CreateKey("orders", CipherAlgorithm.Aes256Gcm);

      var protector = new EnvelopeProtector(ring);
      var envelope = protector.EncryptToArray("orders", new byte[32]).Success!;

      var truncated = envelope[..truncatedLength];
      await Assert.That(protector.DecryptToLease(truncated).Error.Code).IsEqualTo(SecretErrorCode.InvalidEnvelope);
      await Assert.That(EnvelopeProtector.InspectHeader(truncated).Error.Code).IsEqualTo(SecretErrorCode.InvalidEnvelope);
      await Assert.That(protector.NeedsRewrap(truncated)).IsFalse();

      var extended = new byte[envelope.Length + 1];
      envelope.CopyTo(extended, 0);
      extended[^1] = 0x42;

      await Assert.That(protector.DecryptToLease(extended).Error.Code).IsEqualTo(SecretErrorCode.InvalidEnvelope);
      await Assert.That(protector.RewrapToArray(extended).Error.Code).IsEqualTo(SecretErrorCode.InvalidEnvelope);
   }

   [Test]
   public async Task CrossAlgorithmMultiGenerationRewrapPreservesPlaintextAndSurvivesOldKeyRevocation()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      var audit = new RecordingAuditSink();
      using var ring = new InMemoryKeyRing(clock, audit);
      var protector = new EnvelopeProtector(ring, clock, audit);

      ring.CreateKey("billing", CipherAlgorithm.Aes256Gcm);
      var plaintext = Encoding.UTF8.GetBytes("cross-algorithm-rewrap-secret-document");
      var aad = Encoding.UTF8.GetBytes("invoice:2026-06");

      var envV1 = protector.EncryptToArray("billing", plaintext, aad).Success!;

      ring.RotateKey("billing", CipherAlgorithm.ChaCha20Poly1305);
      await Assert.That(protector.NeedsRewrap(envV1)).IsTrue();

      var envV2 = protector.RewrapToArray(envV1).Success!;
      var headerV2 = EnvelopeProtector.InspectHeader(envV2).Success;
      await Assert.That(headerV2.KeyVersion).IsEqualTo(2u);
      await Assert.That(headerV2.KekAlgorithm).IsEqualTo(CipherAlgorithm.ChaCha20Poly1305);
      await Assert.That(headerV2.PayloadAlgorithm).IsEqualTo(CipherAlgorithm.Aes256Gcm);
      await Assert.That(protector.NeedsRewrap(envV2)).IsFalse();

      ring.RotateKey("billing", CipherAlgorithm.Aes256Gcm);
      var envV3 = protector.RewrapToArray(envV2).Success!;
      var headerV3 = EnvelopeProtector.InspectHeader(envV3).Success;
      await Assert.That(headerV3.KeyVersion).IsEqualTo(3u);
      await Assert.That(headerV3.KekAlgorithm).IsEqualTo(CipherAlgorithm.Aes256Gcm);
      await Assert.That(headerV3.PayloadAlgorithm).IsEqualTo(CipherAlgorithm.Aes256Gcm);

      await Assert.That(ring.RevokeKey("billing", 1).IsSuccess).IsTrue();
      await Assert.That(ring.RevokeKey("billing", 2).IsSuccess).IsTrue();

      await Assert.That(protector.DecryptToLease(envV1, aad).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);
      await Assert.That(protector.DecryptToLease(envV2, aad).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);
      await Assert.That(protector.RewrapToArray(envV1).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);

      using var decrypted = protector.DecryptToLease(envV3, aad).Success!;
      await Assert.That(decrypted.ExposeUtf8String()).IsEqualTo("cross-algorithm-rewrap-secret-document");
      await Assert.That(protector.DecryptToLease(envV3, "wrong-aad"u8).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
      var auditEvents = audit.Snapshot();
      await Assert.That(auditEvents.Any(e => e.Action == SecretAuditAction.EnvelopeEncrypted && e.Succeeded)).IsTrue();
      await Assert.That(auditEvents.Any(e => e.Action == SecretAuditAction.EnvelopeRewrapped && e.Succeeded)).IsTrue();
      await Assert.That(auditEvents.Any(e => e.Action == SecretAuditAction.EnvelopeDecrypted && e.Succeeded)).IsTrue();
      await Assert.That(auditEvents.Any(e => e.Action == SecretAuditAction.AccessDenied && !e.Succeeded)).IsTrue();
   }

   [Test]
   public async Task EncryptDecryptAndRewrapValidateKeyPurposeExpiryBuffersAndArguments()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      using var ring = new InMemoryKeyRing(clock);
      var protector = new EnvelopeProtector(ring, clock);

      ring.CreateKey("mac-only", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);
      ring.CreateKey("short-lived", CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, TimeSpan.FromMinutes(10));

      await Assert.That(protector.Encrypt("", "x"u8, new byte[256]).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(protector.Encrypt("short-lived", "hello"u8, new byte[10]).Error.Code).IsEqualTo(SecretErrorCode.BufferTooSmall);
      await Assert.That(protector.EncryptToArray("mac-only", "hello"u8).Error.Code).IsEqualTo(SecretErrorCode.InvalidPurpose);
      await Assert.That(protector.EncryptToArray("missing", "hello"u8).Error.Code).IsEqualTo(SecretErrorCode.KeyNotFound);

      var envelope = protector.EncryptToArray("short-lived", "secret-body"u8).Success!;
      await Assert.That(protector.Decrypt(envelope, new byte[3]).Error.Code).IsEqualTo(SecretErrorCode.BufferTooSmall);
      await Assert.That(protector.Rewrap(envelope, new byte[envelope.Length - 1]).Error.Code).IsEqualTo(SecretErrorCode.BufferTooSmall);

      clock.Advance(TimeSpan.FromMinutes(11));

      await Assert.That(protector.EncryptToArray("short-lived", "new"u8).Error.Code).IsEqualTo(SecretErrorCode.KeyExpired);
      await Assert.That(protector.RewrapToArray(envelope).Error.Code).IsEqualTo(SecretErrorCode.KeyExpired);

      using var historical = protector.DecryptToLease(envelope).Success!;
      await Assert.That(historical.ExposeUtf8String()).IsEqualTo("secret-body");
   }

   [Test]
   public async Task GetEnvelopeLengthRejectsIntegerOverflowAndRewrapHandlesOverlappingBuffers()
   {
      await Assert.That(() => EnvelopeProtector.GetEnvelopeLength("orders", int.MaxValue - 10)).Throws<OverflowException>();

      using var ring = new InMemoryKeyRing();
      ring.CreateKey("orders", CipherAlgorithm.Aes256Gcm);

      var protector = new EnvelopeProtector(ring);
      var plaintext = Encoding.UTF8.GetBytes("overlapping-rewrap-verification-payload");
      var aad = "overlap:aad"u8.ToArray();
      var envLen = EnvelopeProtector.GetEnvelopeLength("orders", plaintext.Length);

      var shiftedForward = new byte[envLen + 8];
      var encRes = protector.Encrypt("orders", plaintext, shiftedForward.AsSpan(0, envLen), aad);
      await Assert.That(encRes.IsSuccess).IsTrue();

      ring.RotateKey("orders", CipherAlgorithm.ChaCha20Poly1305);

      var rewrapRes = protector.Rewrap(shiftedForward.AsSpan(0, envLen), shiftedForward.AsSpan(4, envLen));
      await Assert.That(rewrapRes.IsSuccess).IsTrue();

      using var decrypted = protector.DecryptToLease(shiftedForward.AsSpan(4, envLen), aad).Success!;
      await Assert.That(decrypted.AsSpan().SequenceEqual(plaintext)).IsTrue();
   }

   [Test]
   public async Task EncryptToArrayAndBufferWriterReturnInvalidArgumentConsistentlyWithoutThrowing()
   {
      using var ring = new InMemoryKeyRing();
      var protector = new EnvelopeProtector(ring);
      var writer = new ArrayBufferWriter<byte>();
      var oversizedKeyName = new string('k', ushort.MaxValue + 1);

      await Assert.That(protector.EncryptToArray("", "hello"u8).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(protector.Encrypt("", "hello"u8, writer).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(protector.EncryptToArray(oversizedKeyName, "hello"u8).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(protector.Encrypt(oversizedKeyName, "hello"u8, writer).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(writer.WrittenCount).IsEqualTo(0);
   }
}
