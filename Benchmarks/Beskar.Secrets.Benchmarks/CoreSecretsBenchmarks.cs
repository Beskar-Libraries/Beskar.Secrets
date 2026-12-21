using BenchmarkDotNet.Attributes;
using Beskar.Secrets.Access;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Vault;

namespace Beskar.Secrets.Benchmarks;

[MemoryDiagnoser]
[SimpleJob(launchCount: 1, warmupCount: 3, iterationCount: 8)]
public class CoreSecretsBenchmarks
{
   private InMemoryKeyRing _keyRing = null!;
   private EnvelopeProtector _envelopeProtector = null!;
   private MacProtector _macProtector = null!;
   private AsymmetricSigningKeyRing _ecdsaRing = null!;
   private InMemorySecretVault _vault = null!;
   private ScopedSecretVault _scopedVault = null!;

   private byte[] _payload64 = null!;
   private byte[] _payload4K = null!;
   private byte[] _aad = null!;
   private byte[] _encBuf64 = null!;
   private byte[] _decBuf64 = null!;
   private byte[] _encBuf4K = null!;
   private byte[] _rewrapBuf4K = null!;
   private byte[] _envelopeAes64 = null!;
   private byte[] _envelopeChaCha64 = null!;
   private byte[] _envelopeV1ForRewrap4K = null!;
   private byte[] _macToken = null!;
   private byte[] _macOut = null!;
   private byte[] _ecdsaSig = null!;
   private SecretLease[] _shamirShares = null!;

   [GlobalSetup]
   public void Setup()
   {
      _keyRing = new InMemoryKeyRing();
      _keyRing.CreateKey("aes-key", CipherAlgorithm.Aes256Gcm);
      _keyRing.CreateKey("chacha-key", CipherAlgorithm.ChaCha20Poly1305);
      _keyRing.CreateKey("rewrap-key", CipherAlgorithm.Aes256Gcm);
      _keyRing.CreateKey("hmac-key", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);

      _envelopeProtector = new EnvelopeProtector(_keyRing);
      _macProtector = new MacProtector(_keyRing);

      _ecdsaRing = new AsymmetricSigningKeyRing();
      _ecdsaRing.CreateKey("jwt-es256", SigningAlgorithm.EcdsaP256Sha256);

      _vault = new InMemorySecretVault();
      _vault.Set("payments/stripe-key", "sk_live_benchmark_secret_value_0123456789"u8);

      _scopedVault = _vault.CreateScoped(
         "payments-service",
         [
            SecretPolicyRule.Allow("payments/**", SecretPermission.Read | SecretPermission.List),
            SecretPolicyRule.Deny("payments/admin/**", SecretPermission.All)
         ]);

      _payload64 = new byte[64];
      _payload4K = new byte[4_096];
      _aad = "tenant:acme|entity:customer:42|field:iban"u8.ToArray();

      for (var i = 0; i < _payload64.Length; i++)
      {
         _payload64[i] = (byte)i;
      }

      for (var i = 0; i < _payload4K.Length; i++)
      {
         _payload4K[i] = (byte)(i & 0xFF);
      }

      _encBuf64 = new byte[EnvelopeProtector.GetEnvelopeLength("chacha-key", _payload64.Length)];
      _decBuf64 = new byte[_payload64.Length];
      _encBuf4K = new byte[EnvelopeProtector.GetEnvelopeLength("aes-key", _payload4K.Length)];
      _rewrapBuf4K = new byte[EnvelopeProtector.GetEnvelopeLength("rewrap-key", _payload4K.Length)];

      _envelopeAes64 = _envelopeProtector.EncryptToArray("aes-key", _payload64, _aad).Success!;
      _envelopeChaCha64 = _envelopeProtector.EncryptToArray("chacha-key", _payload64, _aad).Success!;

      _envelopeV1ForRewrap4K = _envelopeProtector.EncryptToArray("rewrap-key", _payload4K, _aad).Success!;
      _keyRing.RotateKey("rewrap-key", CipherAlgorithm.ChaCha20Poly1305);

      _macOut = new byte[MacProtector.TokenLengthBytes];
      _macToken = new byte[MacProtector.TokenLengthBytes];
      _macProtector.Sign("hmac-key", _payload64, _macToken, _aad);

      _ecdsaSig = _ecdsaRing.SignData("jwt-es256", _payload64).Success!;

      using var rootKey = SecretLease.CreateRandom(32);
      _shamirShares = ShamirSecretSharing.Split(rootKey.AsSpan(), totalShares: 5, threshold: 3).Success!;
   }

   [GlobalCleanup]
   public void Cleanup()
   {
      for (var i = 0; i < _shamirShares.Length; i++)
      {
         _shamirShares[i].Dispose();
      }

      _scopedVault.Dispose();
      _vault.Dispose();
      _ecdsaRing.Dispose();
      _keyRing.Dispose();
   }

   [Benchmark]
   public int EnvelopeEncryptAes256Gcm64B()
      => _envelopeProtector.Encrypt("aes-key", _payload64, _encBuf64, _aad).Success;

   [Benchmark]
   public int EnvelopeDecryptAes256Gcm64B()
      => _envelopeProtector.Decrypt(_envelopeAes64, _decBuf64, _aad).Success;

   [Benchmark]
   public int EnvelopeEncryptChaCha20Poly130564B()
      => _envelopeProtector.Encrypt("chacha-key", _payload64, _encBuf64, _aad).Success;

   [Benchmark]
   public int EnvelopeDecryptChaCha20Poly130564B()
      => _envelopeProtector.Decrypt(_envelopeChaCha64, _decBuf64, _aad).Success;

   [Benchmark]
   public int EnvelopeEncryptAes256Gcm4KB()
      => _envelopeProtector.Encrypt("aes-key", _payload4K, _encBuf4K, _aad).Success;

   [Benchmark]
   public int EnvelopeRewrap4KB()
      => _envelopeProtector.Rewrap(_envelopeV1ForRewrap4K, _rewrapBuf4K).Success;

   [Benchmark]
   public int MacSignHmacSha256()
      => _macProtector.Sign("hmac-key", _payload64, _macOut, _aad).Success;

   [Benchmark]
   public uint MacVerifyHmacSha256()
      => _macProtector.Verify("hmac-key", _payload64, _macToken, _aad).Success;

   [Benchmark]
   public byte[] EcdsaP256Sign()
      => _ecdsaRing.SignData("jwt-es256", _payload64).Success!;

   [Benchmark]
   public uint EcdsaP256Verify()
      => _ecdsaRing.VerifyData("jwt-es256", _payload64, _ecdsaSig).Success;

   [Benchmark]
   public int InMemoryVaultGet()
   {
      using var entry = _vault.Get("payments/stripe-key").Success!;
      return entry.Lease.Length;
   }

   [Benchmark]
   public int ScopedVaultAclGet()
   {
      using var entry = _scopedVault.GetAsync("payments/stripe-key").GetAwaiter().GetResult().Success!;
      return entry.Lease.Length;
   }

   [Benchmark]
   public int GeneratedSectionLoad()
   {
      using var section = BenchSecretsSection.LoadAsync(_vault).GetAwaiter().GetResult().Success!;
      return section.StripeKey.Length;
   }

   [Benchmark]
   public int ShamirCombine3Of5()
   {
      using var reconstructed = ShamirSecretSharing.Combine([_shamirShares[0], _shamirShares[2], _shamirShares[4]]).Success!;
      return reconstructed.Length;
   }
}
