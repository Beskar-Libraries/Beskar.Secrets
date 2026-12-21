# MQTT Invalidation Bus (`Beskar.Secrets.Mqtt`)

`Beskar.Secrets.Mqtt` implements `ISecretInvalidationBus` using `Beskar.Mqtt.Client` v5.0 so stateless `SyncedSecretVault` cluster nodes receive sub-millisecond invalidation pushes and automatic watermark catch-up after broker reconnects.

## Security Model

- **Zero secrets on the wire**: Only compact binary `BSKN` v1 frames (`Revision`, `EntityKind`, `MutationKind`, `TargetName`, `OriginNodeId`) travel over MQTT; actual encrypted secret/key rows stay exclusively inside the backing database.
- **Optional topic-bound HMAC-SHA256**: Configure `MqttSecretInvalidationBusOptions.HmacKey` (minimum 16 bytes, stored inside an OS-pinned `PinnedSecretBuffer`) to sign outgoing notifications in an MQTT v5.0 User Property (`x-beskar-signature` by default) and verify incoming frames in constant time (`CryptographicOperations.FixedTimeEquals`), failing closed during concurrent disposal. Topics reject MQTT wildcards (`+`, `#`) and NUL bytes (`\0`). Duplicate signature headers, missing headers, or invalid MACs are rejected before waking the database and increment `TotalRejected` plus `SecretMetrics.RecordAuthFailure("mqtt_invalidation_hmac")`.
- **Reconnect catch-up**: Whenever the underlying `IMqttClient` reconnects, `MqttSecretInvalidationBus` re-subscribes to the topic and invokes `SyncedSecretVault`'s reconnect callback to pull every missed revision since `LastAppliedRevision` (zero missed revocations or destructions).

## Configuration

```csharp
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Secrets.Mqtt.Bus;
using Beskar.Secrets.Mqtt.Options;

await using var bus = new MqttSecretInvalidationBus(
   mqttClient,
   new MqttSecretInvalidationBusOptions
   {
      Topic = "beskar/secrets/prod/invalidations",
      QualityOfService = QualityOfServiceType.AtLeastOnce,
      HmacKey = sharedClusterBusHmacKey,
      SignatureHeaderName = "x-beskar-signature",
      LeaveClientOpen = true
   });
```

## Telemetry Counters

`MqttSecretInvalidationBus` exposes lock-free `Interlocked` properties for diagnostics and monitoring:

- `TotalPublished` - total invalidation frames published by this node.
- `TotalReceived` - total valid remote invalidation frames delivered to `SyncedSecretVault`.
- `TotalRejected` - total incoming frames rejected due to missing/invalid HMAC signature or malformed `BSKN` payload.
