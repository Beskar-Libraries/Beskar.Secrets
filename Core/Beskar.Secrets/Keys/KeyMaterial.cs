using System.Globalization;
using System.Security.Cryptography;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Keys;

internal sealed class KeyMaterial : IDisposable
{
   internal const int KeySizeBytes = 32;

   private readonly PinnedSecretBuffer _buffer;

   internal KeyMaterial(ReadOnlySpan<byte> keyBytes)
   {
      if (keyBytes.Length != KeySizeBytes)
      {
         throw new ArgumentException(
            $"Key material must be exactly {KeySizeBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
            nameof(keyBytes));
      }

      _buffer = PinnedSecretBuffer.CopyFrom(keyBytes, attemptOsLock: true);
   }

   internal static KeyMaterial CreateRandom()
   {
      Span<byte> random = stackalloc byte[KeySizeBytes];

      try
      {
         RandomNumberGenerator.Fill(random);
         return new KeyMaterial(random);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(random);
      }
   }

   internal ReadOnlySpan<byte> AsSpan() => _buffer.AsSpan();

   public void Dispose() => _buffer.Dispose();
}
