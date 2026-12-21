using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Secrets.Contracts.Enums;

/// <summary>
/// Supported authenticated encryption with associated data (AEAD) algorithms.
/// </summary>
[FastEnum]
public enum CipherAlgorithm : byte
{
   /// <summary>AES-256 in Galois/Counter Mode (12-byte nonce, 16-byte authentication tag).</summary>
   Aes256Gcm = 1,

   /// <summary>ChaCha20-Poly1305 AEAD cipher (12-byte nonce, 16-byte authentication tag).</summary>
   ChaCha20Poly1305 = 2
}
