using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Diagnostics;

namespace Beskar.Secrets.Keys;

/// <summary>
/// Versioned ECDSA (ES256 / ES384) asymmetric signing key ring supporting zero-downtime key rotation,
/// public SPKI distribution (for JWKS / external verifiers), and version-tagged detached signatures (<c>BSKG</c>).
/// </summary>
public sealed class AsymmetricSigningKeyRing : IDisposable
{
   private const uint SigMagic = 0x42534B47;
   private const byte SigFormatVersion = 1;

   private readonly Lock _gate = new();
   private readonly Dictionary<string, List<AsymmetricKeyRecord>> _keys = new(StringComparer.Ordinal);
   private readonly TimeProvider _timeProvider;
   private readonly ISecretAuditSink _auditSink;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="AsymmetricSigningKeyRing"/>.</summary>
   public AsymmetricSigningKeyRing(
      TimeProvider? timeProvider = null,
      ISecretAuditSink? auditSink = null)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
      _auditSink = auditSink ?? NullSecretAuditSink.Instance;
   }

   /// <summary>Creates a new version-1 ECDSA signing key family.</summary>
   public Result<SigningPublicKeyInfo, SecretError> CreateKey(
      string keyName,
      SigningAlgorithm algorithm = SigningAlgorithm.EcdsaP256Sha256,
      TimeSpan? lifetime = null)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (!algorithm.IsFastDefined())
      {
         return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported signing algorithm."));
      }

      if (lifetime.HasValue && lifetime.Value <= TimeSpan.Zero)
      {
         return new(SecretError.InvalidArgument("Key lifetime must be positive when specified."));
      }

      SigningPublicKeyInfo createdCopy;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_keys.ContainsKey(keyName))
         {
            return new(SecretError.VersionConflict($"Signing key '{keyName}' already exists."));
         }

         var now = _timeProvider.GetUtcNow();

         if (!TryComputeExpiresAt(now, lifetime, out var expiresAt))
         {
            return new(SecretError.InvalidArgument("Key lifetime exceeds maximum representable timestamp."));
         }

         var ecdsa = CreateEcdsa(algorithm);
         var committed = false;

         try
         {
            var spki = ecdsa.ExportSubjectPublicKeyInfo();
            var info = new SigningPublicKeyInfo(keyName, 1, algorithm, KeyVersionState.Active, now, expiresAt, spki);

            _keys[keyName] = [new AsymmetricKeyRecord(info, ecdsa)];
            committed = true;
            createdCopy = ClonePublicKeyInfo(info);
            pendingAudit = CreateAuditEvent(now, SecretAuditAction.KeyCreated, keyName, 1, succeeded: true);
         }
         finally
         {
            if (!committed)
            {
               ecdsa.Dispose();
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return new(createdCopy);
   }

   /// <summary>Rotates a signing key family to a new active version while keeping older versions available for signature verification.</summary>
   public Result<SigningPublicKeyInfo, SecretError> RotateKey(
      string keyName,
      SigningAlgorithm? newAlgorithm = null,
      TimeSpan? lifetime = null)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (lifetime.HasValue && lifetime.Value <= TimeSpan.Zero)
      {
         return new(SecretError.InvalidArgument("Key lifetime must be positive when specified."));
      }

      SigningPublicKeyInfo rotatedCopy;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_keys.TryGetValue(keyName, out var list) || list.Count == 0)
         {
            return new(SecretError.KeyNotFound(keyName));
         }

         var latest = list[^1];

         if (latest.Info.Version == uint.MaxValue)
         {
            return new(SecretError.VersionConflict($"Signing key '{keyName}' has reached the maximum version limit."));
         }

         var algorithm = newAlgorithm ?? latest.Info.Algorithm;

         if (!algorithm.IsFastDefined())
         {
            return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported signing algorithm."));
         }

         var now = _timeProvider.GetUtcNow();

         if (!TryComputeExpiresAt(now, lifetime, out var expiresAt))
         {
            return new(SecretError.InvalidArgument("Key lifetime exceeds maximum representable timestamp."));
         }

         var ecdsa = CreateEcdsa(algorithm);
         var committed = false;

         try
         {
            var nextVersion = latest.Info.Version + 1;
            var spki = ecdsa.ExportSubjectPublicKeyInfo();
            var info = new SigningPublicKeyInfo(keyName, nextVersion, algorithm, KeyVersionState.Active, now, expiresAt, spki);

            foreach (var existing in list)
            {
               if (existing.Info.State == KeyVersionState.Active)
               {
                  existing.Info = existing.Info with { State = KeyVersionState.DecryptOnly };
               }
            }

            list.Add(new AsymmetricKeyRecord(info, ecdsa));
            committed = true;

            SecretMetrics.RecordKeyRotation(keyName);
            rotatedCopy = ClonePublicKeyInfo(info);
            pendingAudit = CreateAuditEvent(now, SecretAuditAction.KeyRotated, keyName, nextVersion, succeeded: true);
         }
         finally
         {
            if (!committed)
            {
               ecdsa.Dispose();
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return new(rotatedCopy);
   }

   /// <summary>
   /// Revokes a specific signing key version and disposes its private key handle.
   /// Refuses to revoke the currently active primary version unless <paramref name="allowRevokeActive"/> is <see langword="true"/>.
   /// </summary>
   public VoidResult<SecretError> RevokeKey(string keyName, uint version, bool allowRevokeActive = false)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      VoidResult<SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_keys.TryGetValue(keyName, out var list))
         {
            return new(SecretError.KeyNotFound(keyName, version));
         }

         var record = FindVersion(list, version);

         if (record is null)
         {
            return new(SecretError.KeyNotFound(keyName, version));
         }

         if (!allowRevokeActive && record.Info.State == KeyVersionState.Active)
         {
            SecretMetrics.RecordGuardedOperation("revoke_active_signing_key");
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.OperationGuarded, keyName, version, succeeded: false, SecretErrorCode.OperationGuarded);
            result = new(SecretError.OperationGuarded(
               $"Refusing to revoke active primary signing key '{keyName}' version {version.ToString(CultureInfo.InvariantCulture)}. Rotate first, or pass allowRevokeActive: true."));
         }
         else
         {
            record.Info = record.Info with { State = KeyVersionState.Revoked };
            record.Key.Dispose();
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.KeyRevoked, keyName, version, succeeded: true);
            result = new();
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <summary>Signs <paramref name="data"/> using the active primary key version and returns a self-describing versioned signature (<c>BSKG</c>).</summary>
   public Result<byte[], SecretError> SignData(string keyName, ReadOnlySpan<byte> data)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      Result<byte[], SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_keys.TryGetValue(keyName, out var list))
         {
            return new(SecretError.KeyNotFound(keyName));
         }

         var primary = FindPrimary(list);

         if (primary is null)
         {
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.AccessDenied, keyName, 0, succeeded: false, SecretErrorCode.KeyRevoked);
            result = new(SecretError.Create(SecretErrorCode.KeyRevoked, $"Signing key '{keyName}' has no active version."));
         }
         else if (primary.Info.ExpiresAt.HasValue && _timeProvider.GetUtcNow() >= primary.Info.ExpiresAt.Value)
         {
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.AccessDenied, keyName, primary.Info.Version, succeeded: false, SecretErrorCode.KeyExpired);
            result = new(SecretError.Create(
               SecretErrorCode.KeyExpired,
               $"Signing key '{keyName}' version {primary.Info.Version.ToString(CultureInfo.InvariantCulture)} has expired."));
         }
         else
         {
            var hashAlg = GetHashAlgorithm(primary.Info.Algorithm);
            var sigSize = GetIeeeP1363SignatureLength(primary.Info.Algorithm);
            var output = new byte[10 + sigSize];

            BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(0, 4), SigMagic);
            output[4] = SigFormatVersion;
            output[5] = (byte)primary.Info.Algorithm;
            BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(6, 4), primary.Info.Version);

            if (!primary.Key.TrySignData(data, output.AsSpan(10, sigSize), hashAlg, DSASignatureFormat.IeeeP1363FixedFieldConcatenation, out var written) || written != sigSize)
            {
               result = new(SecretError.CorruptedData("Failed to produce ECDSA signature."));
            }
            else
            {
               result = new(output);
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <summary>Verifies a versioned <c>BSKG</c> signature against the key version embedded in the signature header.</summary>
   public Result<uint, SecretError> VerifyData(string keyName, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (signature.Length < 10)
      {
         SecretMetrics.RecordAuthFailure("sig_length");
         return new(SecretError.AuthenticationFailed("Signature is truncated."));
      }

      var magic = BinaryPrimitives.ReadUInt32BigEndian(signature[0..4]);

      if (magic != SigMagic || signature[4] != SigFormatVersion)
      {
         SecretMetrics.RecordAuthFailure("sig_header");
         return new(SecretError.AuthenticationFailed("Invalid signature header."));
      }

      var algorithm = (SigningAlgorithm)signature[5];
      var keyVersion = BinaryPrimitives.ReadUInt32BigEndian(signature[6..10]);
      var rawSig = signature[10..];
      Result<uint, SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_keys.TryGetValue(keyName, out var list))
         {
            return new(SecretError.KeyNotFound(keyName, keyVersion));
         }

         var record = FindVersion(list, keyVersion);

         if (record is null)
         {
            return new(SecretError.KeyNotFound(keyName, keyVersion));
         }

         if (record.Info.State == KeyVersionState.Revoked)
         {
            SecretMetrics.RecordAuthFailure("sig_revoked");
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.AccessDenied, keyName, keyVersion, succeeded: false, SecretErrorCode.KeyRevoked);
            result = new(SecretError.Create(
               SecretErrorCode.KeyRevoked,
               $"Signing key '{keyName}' version {keyVersion.ToString(CultureInfo.InvariantCulture)} is revoked."));
         }
         else if (record.Info.Algorithm != algorithm)
         {
            SecretMetrics.RecordAuthFailure("sig_alg_mismatch");
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.AccessDenied, keyName, keyVersion, succeeded: false, SecretErrorCode.AuthenticationFailed);
            result = new(SecretError.AuthenticationFailed("Signature algorithm mismatch."));
         }
         else
         {
            var valid = record.Key.VerifyData(data, rawSig, GetHashAlgorithm(algorithm), DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

            if (!valid)
            {
               SecretMetrics.RecordAuthFailure("sig_invalid");
               pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.AccessDenied, keyName, keyVersion, succeeded: false, SecretErrorCode.AuthenticationFailed);
               result = new(SecretError.AuthenticationFailed("Asymmetric signature verification failed."));
            }
            else
            {
               result = new(keyVersion);
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <summary>Exports all non-revoked public keys for a key family (suitable for publishing a JWKS endpoint).</summary>
   public IReadOnlyList<SigningPublicKeyInfo> ExportPublicKeys(string keyName)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return [];
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_keys.TryGetValue(keyName, out var list))
         {
            return [];
         }

         var result = new List<SigningPublicKeyInfo>();

         foreach (var record in list)
         {
            if (record.Info.State != KeyVersionState.Revoked)
            {
               result.Add(ClonePublicKeyInfo(record.Info));
            }
         }

         return result;
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      lock (_gate)
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;

         foreach (var list in _keys.Values)
         {
            foreach (var record in list)
            {
               record.Dispose();
            }
         }

         _keys.Clear();
      }
   }

   private static SigningPublicKeyInfo ClonePublicKeyInfo(in SigningPublicKeyInfo info)
      => info with { SubjectPublicKeyInfo = info.SubjectPublicKeyInfo.ToArray() };

   private static bool TryComputeExpiresAt(DateTimeOffset now, TimeSpan? lifetime, out DateTimeOffset? expiresAt)
   {
      if (!lifetime.HasValue)
      {
         expiresAt = null;
         return true;
      }

      if (lifetime.Value <= TimeSpan.Zero || lifetime.Value > DateTimeOffset.MaxValue - now)
      {
         expiresAt = null;
         return false;
      }

      expiresAt = now.Add(lifetime.Value);
      return true;
   }

   private static SecretAuditEvent CreateAuditEvent(
      DateTimeOffset timestamp,
      SecretAuditAction action,
      string target,
      uint version,
      bool succeeded,
      SecretErrorCode errorCode = SecretErrorCode.None)
      => new(timestamp, action, target, version, succeeded, errorCode);

   private void RecordAuditIfPresent(SecretAuditEvent? auditEvent)
   {
      if (auditEvent.HasValue)
      {
         var evt = auditEvent.Value;
         _auditSink.Record(in evt);
      }
   }

   private static ECDsa CreateEcdsa(SigningAlgorithm algorithm) => algorithm switch
   {
      SigningAlgorithm.EcdsaP256Sha256 => ECDsa.Create(ECCurve.NamedCurves.nistP256),
      SigningAlgorithm.EcdsaP384Sha384 => ECDsa.Create(ECCurve.NamedCurves.nistP384),
      _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
   };

   private static HashAlgorithmName GetHashAlgorithm(SigningAlgorithm algorithm) => algorithm switch
   {
      SigningAlgorithm.EcdsaP256Sha256 => HashAlgorithmName.SHA256,
      SigningAlgorithm.EcdsaP384Sha384 => HashAlgorithmName.SHA384,
      _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
   };

   private static int GetIeeeP1363SignatureLength(SigningAlgorithm algorithm) => algorithm switch
   {
      SigningAlgorithm.EcdsaP256Sha256 => 64,
      SigningAlgorithm.EcdsaP384Sha384 => 96,
      _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
   };

   private static AsymmetricKeyRecord? FindPrimary(List<AsymmetricKeyRecord> list)
   {
      for (var i = list.Count - 1; i >= 0; i--)
      {
         if (list[i].Info.State == KeyVersionState.Active)
         {
            return list[i];
         }
      }

      return null;
   }

   private static AsymmetricKeyRecord? FindVersion(List<AsymmetricKeyRecord> list, uint version)
   {
      for (var i = 0; i < list.Count; i++)
      {
         if (list[i].Info.Version == version)
         {
            return list[i];
         }
      }

      return null;
   }

   private void ThrowIfDisposed()
   {
      if (_disposed)
      {
         throw new ObjectDisposedException(nameof(AsymmetricSigningKeyRing));
      }
   }
}
