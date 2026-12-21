using Beskar.Secrets.Contracts.Enums;

namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Decoded metadata header for a <c>Beskar.Secrets</c> binary envelope (<c>BSKE</c> v2).
/// </summary>
/// <param name="FormatVersion">Wire format version number.</param>
/// <param name="KekAlgorithm">AEAD cipher algorithm used to wrap the DEK under the HKDF-derived KEK wrapping key.</param>
/// <param name="PayloadAlgorithm">AEAD cipher algorithm used to encrypt the payload ciphertext under the DEK.</param>
/// <param name="KeyName">Key-encryption key family name.</param>
/// <param name="KeyVersion">Key-encryption key version used to wrap the DEK.</param>
/// <param name="HeaderLength">Total header byte length preceding the payload ciphertext.</param>
/// <param name="CiphertextLength">Byte length of the encrypted payload ciphertext.</param>
public readonly record struct EnvelopeHeader(
   byte FormatVersion,
   CipherAlgorithm KekAlgorithm,
   CipherAlgorithm PayloadAlgorithm,
   string KeyName,
   uint KeyVersion,
   int HeaderLength,
   int CiphertextLength);
