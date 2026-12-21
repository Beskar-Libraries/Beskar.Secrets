using System.Security.Cryptography;

namespace Beskar.Secrets.KeyProviders.Protocols;

internal sealed class ZeroingByteArrayContent : ByteArrayContent
{
   private readonly byte[] _buffer;

   internal ZeroingByteArrayContent(byte[] buffer)
      : base(buffer)
   {
      _buffer = buffer;
   }

   protected override void Dispose(bool disposing)
   {
      CryptographicOperations.ZeroMemory(_buffer);
      base.Dispose(disposing);
   }
}
