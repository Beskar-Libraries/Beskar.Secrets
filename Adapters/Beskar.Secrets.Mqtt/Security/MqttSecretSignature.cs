using System.Buffers;
using System.Security.Cryptography;
using Beskar.Memory.Owners;
using Beskar.Mqtt.Protocol.Collections;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Secrets.Mqtt.Security;

internal static class MqttSecretSignature
{
   public const int SignatureUtf8Length = 7 + 64;

   public static void WriteSignatureUtf8(
      ReadOnlySpan<byte> topicUtf8,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> hmacKey,
      Span<byte> destination)
   {
      Span<byte> hash = stackalloc byte[32];

      try
      {
         ComputeTopicBoundHmac(topicUtf8, payload, hmacKey, hash);
         "sha256="u8.CopyTo(destination);
         Convert.TryToHexStringLower(hash, destination[7..], out _);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(hash);
      }
   }

   public static bool VerifySignature(
      ReadOnlySpan<byte> topicUtf8,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> candidateUtf8,
      ReadOnlySpan<byte> hmacKey)
   {
      if (candidateUtf8.Length != SignatureUtf8Length)
      {
         return false;
      }

      Span<byte> expected = stackalloc byte[SignatureUtf8Length];

      try
      {
         WriteSignatureUtf8(topicUtf8, payload, hmacKey, expected);
         return CryptographicOperations.FixedTimeEquals(expected, candidateUtf8);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(expected);
      }
   }

   public static bool TryGetUserPropertyValue(
      UserPropertyCollection properties,
      ReadOnlySpan<byte> keyUtf8,
      out ReadOnlyMemory<byte> value,
      out bool isDuplicate)
   {
      value = ReadOnlyMemory<byte>.Empty;
      isDuplicate = false;

      if (keyUtf8.IsEmpty)
      {
         return false;
      }

      var found = false;
      var enumerator = properties.GetDirectEnumerator();

      while (enumerator.MoveNext())
      {
         var current = enumerator.Current;

         if (current.Identifier != PropertyIdentifier.UserProperty)
         {
            continue;
         }

         var userProp = current.AsUserProperty();

         if (!SequenceEqualsAsciiIgnoreCase(userProp.KeyBytes, keyUtf8))
         {
            continue;
         }

         if (found)
         {
            value = ReadOnlyMemory<byte>.Empty;
            isDuplicate = true;
            return false;
         }

         value = userProp.ValueBytes.IsSingleSegment
            ? userProp.ValueBytes.First
            : userProp.ValueBytes.ToArray();

         found = true;
      }

      return found;
   }

   private static void ComputeTopicBoundHmac(
      ReadOnlySpan<byte> topicUtf8,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> hmacKey,
      Span<byte> destination)
   {
      var totalLength = checked(topicUtf8.Length + 1 + payload.Length);

      if (totalLength <= 512)
      {
         Span<byte> input = stackalloc byte[totalLength];
         topicUtf8.CopyTo(input);
         input[topicUtf8.Length] = 0;
         payload.CopyTo(input[(topicUtf8.Length + 1)..]);

         HMACSHA256.HashData(hmacKey, input, destination);
         return;
      }

      using var rented = new SpanOwner<byte>(totalLength, clearArray: false);
      var span = rented.Span;

      topicUtf8.CopyTo(span);
      span[topicUtf8.Length] = 0;
      payload.CopyTo(span[(topicUtf8.Length + 1)..]);

      HMACSHA256.HashData(hmacKey, span, destination);
   }

   private static bool SequenceEqualsAsciiIgnoreCase(
      ReadOnlySequence<byte> sequence,
      ReadOnlySpan<byte> target)
   {
      if (sequence.Length != target.Length)
      {
         return false;
      }

      if (sequence.IsSingleSegment)
      {
         return SpanEqualsAsciiIgnoreCase(sequence.FirstSpan, target);
      }

      var offset = 0;

      foreach (var segment in sequence)
      {
         var span = segment.Span;

         if (!SpanEqualsAsciiIgnoreCase(span, target.Slice(offset, span.Length)))
         {
            return false;
         }

         offset += span.Length;
      }

      return true;
   }

   private static bool SpanEqualsAsciiIgnoreCase(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
   {
      for (var i = 0; i < left.Length; i++)
      {
         var a = left[i];
         var b = right[i];

         if (a == b)
         {
            continue;
         }

         if (a is >= (byte)'A' and <= (byte)'Z')
         {
            a = (byte)(a + 32);
         }

         if (b is >= (byte)'A' and <= (byte)'Z')
         {
            b = (byte)(b + 32);
         }

         if (a != b)
         {
            return false;
         }
      }

      return true;
   }
}
