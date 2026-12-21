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

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_keys.ContainsKey(keyName))
         {
            return new(SecretError.VersionConflict($"Signing key '{keyName}' already exists."));
         }

         var ecdsa = CreateEcdsa(algorithm);
         var committed = false;

         try
         {
            var now = _timeProvider.GetUtcNow();
            DateTimeOffset? expiresAt = lifetime.HasValue ? now.Add(lifetime.Value) : null;
            var spki = ecdsa.ExportSubjectPublicKeyInfo();
            var info = new SigningPublicKeyInfo(keyName, 1, algorithm, KeyVersionState.Active, now, expiresAt, spki);

            _keys[keyName] = [new AsymmetricKeyRecord(info, ecdsa)];
            committed = true;

            EmitAudit(SecretAuditAction.KeyCreated, keyName, 1, succeeded: true);
            return new(ClonePublicKeyInfo(info));
         }
         finally
         {
            if (!committed)
            {
               ecdsa.Dispose();
            }
         }
      }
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

         var ecdsa = CreateEcdsa(algorithm);
         var committed = false;

         try
         {
            var nextVersion = latest.Info.Version + 1;
            var now = _timeProvider.GetUtcNow();
            DateTimeOffset? expiresAt = lifetime.HasValue ? now.Add(lifetime.Value) : null;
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
            EmitAudit(SecretAuditAction.KeyRotated, keyName, nextVersion, succeeded: true);

            return new(ClonePublicKeyInfo(info));
         }
         finally
         {
            if (!committed)
            {
               ecdsa.Dispose();
            }
         }
      }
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
            EmitAudit(SecretAuditAction.OperationGuarded, keyName, version, succeeded: false, SecretErrorCode.OperationGuarded);
            return new(SecretError.OperationGuarded(
               $"Refusing to revoke active primary signing key '{keyName}' version {version.ToString(CultureInfo.InvariantCulture)}. Rotate first, or pass allowRevokeActive: true."));
         }

         record.Info = record.Info with { State = KeyVersionState.Revoked };
         record.Key.Dispose();
         EmitAudit(SecretAuditAction.KeyRevoked, keyName, version, succeeded: true);

         return new();
      }
   }

   /// <summary>Signs <paramref name="data"/> using the active primary key version and returns a self-describing versioned signature (<c>BSKG</c>).</summary>
   public Result<byte[], SecretError> SignData(string keyName, ReadOnlySpan<byte> data)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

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
            EmitAudit(SecretAuditAction.AccessDenied, keyName, 0, succeeded: false, SecretErrorCode.KeyRevoked);
            return new(SecretError.Create(SecretErrorCode.KeyRevoked, $"Signing key '{keyName}' has no active version."));
         }

         if (primary.Info.ExpiresAt.HasValue && _timeProvider.GetUtcNow() >= primary.Info.ExpiresAt.Value)
         {
            EmitAudit(SecretAuditAction.AccessDenied, keyName, primary.Info.Version, succeeded: false, SecretErrorCode.KeyExpired);
            return new(SecretError.Create(
               SecretErrorCode.KeyExpired,
               $"Signing key '{keyName}' version {primary.Info.Version.ToString(CultureInfo.InvariantCulture)} has expired."));
         }

         var hashAlg = GetHashAlgorithm(primary.Info.Algorithm);
         var sigSize = GetIeeeP1363SignatureLength(primary.Info.Algorithm);
         var output = new byte[10 + sigSize];

         BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(0, 4), SigMagic);
         output[4] = SigFormatVersion;
         output[5] = (byte)primary.Info.Algorithm;
         BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(6, 4), primary.Info.Version);

         if (!primary.Key.TrySignData(data, output.AsSpan(10, sigSize), hashAlg, DSASignatureFormat.IeeeP1363FixedFieldConcatenation, out var written) || written != sigSize)
         {
            return new(SecretError.CorruptedData("Failed to produce ECDSA signature."));
         }

         return new(output);
      }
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
            EmitAudit(SecretAuditAction.AccessDenied, keyName, keyVersion, succeeded: false, SecretErrorCode.KeyRevoked);
            return new(SecretError.Create(
               SecretErrorCode.KeyRevoked,
               $"Signing key '{keyName}' version {keyVersion.ToString(CultureInfo.InvariantCulture)} is revoked."));
         }

         if (record.Info.Algorithm != algorithm)
         {
            SecretMetrics.RecordAuthFailure("sig_alg_mismatch");
            EmitAudit(SecretAuditAction.AccessDenied, keyName, keyVersion, succeeded: false, SecretErrorCode.AuthenticationFailed);
            return new(SecretError.AuthenticationFailed("Signature algorithm mismatch."));
         }

         var valid = record.Key.VerifyData(data, rawSig, GetHashAlgorithm(algorithm), DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

         if (!valid)
         {
            SecretMetrics.RecordAuthFailure("sig_invalid");
            EmitAudit(SecretAuditAction.AccessDenied, keyName, keyVersion, succeeded: false, SecretErrorCode.AuthenticationFailed);
            return new(SecretError.AuthenticationFailed("Asymmetric signature verification failed."));
         }

         return new(keyVersion);
      }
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

   private void EmitAudit(
      SecretAuditAction action,
      string target,
      uint version,
      bool succeeded,
      SecretErrorCode errorCode = SecretErrorCode.None)
   {
      var evt = new SecretAuditEvent(_timeProvider.GetUtcNow(), action, target, version, succeeded, errorCode);
      _auditSink.Record(in evt);
   }

   private void ThrowIfDisposed()
   {
      if (_disposed)
      {
         throw new ObjectDisposedException(nameof(AsymmetricSigningKeyRing));
      }
   }
}
