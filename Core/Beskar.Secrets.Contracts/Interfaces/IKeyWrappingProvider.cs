using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Contracts.Interfaces;

/// <summary>
/// External root-of-trust key wrapping contract (such as Windows DPAPI, HashiCorp Vault Transit,
/// Azure Key Vault, AWS KMS, or a PKCS#11 HSM) used to wrap and unwrap a 256-bit local or cluster root key.
/// </summary>
public interface IKeyWrappingProvider
{
   /// <summary>Encrypts (wraps) raw root key bytes using the external key-protection authority and returns an opaque ciphertext blob.</summary>
   public ValueTask<Result<byte[], SecretError>> WrapKeyAsync(
      ReadOnlyMemory<byte> plaintextKey,
      CancellationToken ct = default);

   /// <summary>Decrypts (unwraps) a wrapped root key blob into a memory-safe, disposable <see cref="SecretLease"/>.</summary>
   public ValueTask<Result<SecretLease, SecretError>> UnwrapKeyAsync(
      ReadOnlyMemory<byte> wrappedKeyBlob,
      CancellationToken ct = default);
}
