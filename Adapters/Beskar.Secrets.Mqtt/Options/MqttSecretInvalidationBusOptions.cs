using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Secrets.Mqtt.Options;

/// <summary>
/// Configuration options for <see cref="Bus.MqttSecretInvalidationBus"/>.
/// </summary>
public sealed class MqttSecretInvalidationBusOptions
{
   /// <summary>
   /// Gets or sets the MQTT topic used to publish and subscribe to secret and key invalidation notifications.
   /// Defaults to <c>"beskar/secrets/invalidations"</c>.
   /// </summary>
   public string Topic { get; init; } = "beskar/secrets/invalidations";

   /// <summary>Gets or sets the MQTT QoS level used for invalidation notifications. Defaults to <see cref="QualityOfServiceType.AtLeastOnce"/>.</summary>
   public QualityOfServiceType QualityOfService { get; init; } = QualityOfServiceType.AtLeastOnce;

   /// <summary>Gets or sets whether disposing the invalidation bus leaves the underlying <c>IMqttClient</c> open. Defaults to <see langword="true"/>.</summary>
   public bool LeaveClientOpen { get; init; } = true;

   /// <summary>
   /// Gets or sets an optional shared HMAC-SHA256 key used to authenticate MQTT v5.0 invalidation notifications.
   /// When configured, outgoing notifications are signed with a topic-bound MAC in <see cref="SignatureHeaderName"/>
   /// and incoming unsigned or tampered notifications are rejected before triggering a database sync.
   /// In production clusters, always configure a high-entropy shared key (at least 32 bytes) to prevent unauthorized
   /// broker publishers from triggering database sync amplification.
   /// </summary>
   public ReadOnlyMemory<byte>? HmacKey { get; init; }

   /// <summary>Gets or sets the MQTT v5.0 User Property name carrying the HMAC signature. Defaults to <c>"x-beskar-signature"</c>.</summary>
   public string SignatureHeaderName { get; init; } = "x-beskar-signature";
}
