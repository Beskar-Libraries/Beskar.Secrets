using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Common.Builders.Subscribing;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Collections;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Mqtt.Options;
using Beskar.Secrets.Mqtt.Security;
using Beskar.Secrets.Synced.Codecs;
using Beskar.Secrets.Synced.Interfaces;
using Beskar.Secrets.Synced.Models;

namespace Beskar.Secrets.Mqtt.Bus;

/// <summary>
/// <see cref="ISecretInvalidationBus"/> implementation powered by <c>Beskar.Mqtt.Client</c>.
/// Broadcasts compact binary <see cref="SecretSyncNotification"/> frames over any <c>Beskar.Networking</c>
/// transport (Memory, TCP, QUIC, WebSockets, UDS, Named Pipes), supports optional topic-bound HMAC-SHA256
/// authentication via MQTT v5.0 User Properties, and triggers automatic watermark catch-up on reconnect.
/// </summary>
public sealed class MqttSecretInvalidationBus : ISecretInvalidationBus
{
   private const int MinHmacKeyLengthBytes = 16;
   private const int MaxNotificationPayloadBytes = 19 + ushort.MaxValue + ushort.MaxValue;

   private readonly IMqttClient _client;
   private readonly MqttSecretInvalidationBusOptions _options;
   private readonly byte[] _topicUtf8;
   private readonly byte[] _signatureHeaderUtf8;
   private readonly bool _requireHmac;
   private readonly Lock _keyLock = new();
   private PinnedSecretBuffer? _hmacKey;
   private long _totalPublished;
   private long _totalReceived;
   private long _totalRejected;
   private int _disposed;

   /// <summary>Initializes a new <see cref="MqttSecretInvalidationBus"/> wrapping an <see cref="IMqttClient"/>.</summary>
   public MqttSecretInvalidationBus(
      IMqttClient client,
      MqttSecretInvalidationBusOptions? options = null)
   {
      ArgumentNullException.ThrowIfNull(client);

      _client = client;
      _options = options ?? new MqttSecretInvalidationBusOptions();

      if (string.IsNullOrWhiteSpace(_options.Topic))
      {
         throw new ArgumentException("MQTT invalidation topic must not be empty.", nameof(options));
      }

      if (_options.Topic.Contains('+', StringComparison.Ordinal)
         || _options.Topic.Contains('#', StringComparison.Ordinal)
         || _options.Topic.Contains('\0', StringComparison.Ordinal))
      {
         throw new ArgumentException("MQTT invalidation topic must not contain wildcard characters ('+', '#') or NUL bytes.", nameof(options));
      }

      if (_options.QualityOfService is not (QualityOfServiceType.AtMostOnce or QualityOfServiceType.AtLeastOnce or QualityOfServiceType.ExactlyOnce))
      {
         throw new ArgumentOutOfRangeException(nameof(options), "Unsupported MQTT quality of service level.");
      }

      if (_options.HmacKey.HasValue)
      {
         if (_options.HmacKey.Value.Length < MinHmacKeyLengthBytes)
         {
            throw new ArgumentException("HMAC key must be at least 16 bytes (128 bits) when specified.", nameof(options));
         }

         if (string.IsNullOrWhiteSpace(_options.SignatureHeaderName))
         {
            throw new ArgumentException("Signature header name must not be empty when HmacKey is configured.", nameof(options));
         }

         _requireHmac = true;
         _hmacKey = PinnedSecretBuffer.CopyFrom(_options.HmacKey.Value.Span, attemptOsLock: true);
      }

      _topicUtf8 = Encoding.UTF8.GetBytes(_options.Topic);
      _signatureHeaderUtf8 = string.IsNullOrEmpty(_options.SignatureHeaderName)
         ? []
         : Encoding.UTF8.GetBytes(_options.SignatureHeaderName);
   }

   /// <summary>Gets the MQTT topic used by this invalidation bus.</summary>
   public string Topic => _options.Topic;

   /// <summary>Gets the total number of invalidation notifications published by this node.</summary>
   public long TotalPublished => Volatile.Read(ref _totalPublished);

   /// <summary>Gets the total number of valid remote invalidation notifications delivered to subscribers.</summary>
   public long TotalReceived => Volatile.Read(ref _totalReceived);

   /// <summary>Gets the total number of incoming messages rejected due to invalid HMAC signature or malformed payload.</summary>
   public long TotalRejected => Volatile.Read(ref _totalRejected);

   /// <inheritdoc />
   public async ValueTask PublishAsync(SecretSyncNotification notification, CancellationToken ct = default)
   {
      if (Volatile.Read(ref _disposed) != 0 || !_client.IsConnected)
      {
         return;
      }

      var payload = SecretSyncNotificationCodec.Encode(in notification);

      var publishOptions = new PublishOptions(128)
      {
         TopicUtf8Bytes = _topicUtf8,
         Payload = new ReadOnlySequence<byte>(payload),
         QualityOfService = _options.QualityOfService,
         Retain = false
      };

      if (!TryAppendSignatureIfConfigured(publishOptions, payload))
      {
         return;
      }

      await _client.PublishAsync(publishOptions, ct).ConfigureAwait(false);
      Interlocked.Increment(ref _totalPublished);
   }

   /// <inheritdoc />
   public async ValueTask<IDisposable> SubscribeAsync(
      Func<SecretSyncNotification, ValueTask> onNotification,
      Func<ValueTask> onReconnected,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(onNotification);
      ArgumentNullException.ThrowIfNull(onReconnected);

      if (Volatile.Read(ref _disposed) != 0)
      {
         throw new ObjectDisposedException(nameof(MqttSecretInvalidationBus));
      }

      var receiveSub = _client.AddMessageReceiveHandler(async (ctx, _) =>
      {
         if (Volatile.Read(ref _disposed) != 0)
         {
            return;
         }

         if (!string.Equals(ctx.Message.Topic, _options.Topic, StringComparison.Ordinal))
         {
            return;
         }

         var payloadSpan = ctx.Message.Payload.Span;

         if (payloadSpan.Length > MaxNotificationPayloadBytes)
         {
            Interlocked.Increment(ref _totalRejected);
            SecretMetrics.RecordAuthFailure("mqtt_invalidation_oversized");
            return;
         }

         if (!VerifySignatureIfConfigured(ctx.Message.UserProperties, payloadSpan))
         {
            Interlocked.Increment(ref _totalRejected);
            SecretMetrics.RecordAuthFailure("mqtt_invalidation_hmac");
            return;
         }

         var decoded = SecretSyncNotificationCodec.Decode(payloadSpan);

         if (decoded.IsSuccess)
         {
            Interlocked.Increment(ref _totalReceived);
            await onNotification(decoded.Success).ConfigureAwait(false);
         }
         else
         {
            Interlocked.Increment(ref _totalRejected);
         }
      });

      var connectSub = _client.AddConnectedHandler(async (_, token) =>
      {
         if (Volatile.Read(ref _disposed) != 0)
         {
            return;
         }

         await SubscribeTopicIfConnectedAsync(token).ConfigureAwait(false);
         await onReconnected().ConfigureAwait(false);
      });

      try
      {
         await SubscribeTopicIfConnectedAsync(ct).ConfigureAwait(false);
         return new MqttCompositeSubscription(receiveSub, connectSub);
      }
      catch
      {
         receiveSub.Dispose();
         connectSub.Dispose();
         throw;
      }
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      lock (_keyLock)
      {
         _hmacKey?.Dispose();
         _hmacKey = null;
      }

      if (!_options.LeaveClientOpen)
      {
         await _client.DisposeAsync().ConfigureAwait(false);
      }
   }

   private bool TryAppendSignatureIfConfigured(PublishOptions options, ReadOnlySpan<byte> payload)
   {
      if (!_requireHmac)
      {
         return true;
      }

      Span<byte> signature = stackalloc byte[MqttSecretSignature.SignatureUtf8Length];

      try
      {
         lock (_keyLock)
         {
            if (Volatile.Read(ref _disposed) != 0 || _hmacKey is null)
            {
               return false;
            }

            MqttSecretSignature.WriteSignatureUtf8(_topicUtf8, payload, _hmacKey.AsSpan(), signature);
         }

         options.UserProperties.Add(_signatureHeaderUtf8, signature);
         return true;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(signature);
      }
   }

   private bool VerifySignatureIfConfigured(
      UserPropertyCollection properties,
      ReadOnlySpan<byte> payload)
   {
      if (!_requireHmac)
      {
         return true;
      }

      if (!MqttSecretSignature.TryGetUserPropertyValue(properties, _signatureHeaderUtf8, out var candidateSig, out _))
      {
         return false;
      }

      lock (_keyLock)
      {
         if (Volatile.Read(ref _disposed) != 0 || _hmacKey is null)
         {
            return false;
         }

         return MqttSecretSignature.VerifySignature(_topicUtf8, payload, candidateSig.Span, _hmacKey.AsSpan());
      }
   }

   private async ValueTask SubscribeTopicIfConnectedAsync(CancellationToken ct)
   {
      if (!_client.IsConnected)
      {
         return;
      }

      var subscribeOptions = SubscribeOptions.Create()
         .WithTopicFilter(_options.Topic, _options.QualityOfService)
         .Build();

      await _client.SubscribeAsync(subscribeOptions, ct).ConfigureAwait(false);
   }
}
