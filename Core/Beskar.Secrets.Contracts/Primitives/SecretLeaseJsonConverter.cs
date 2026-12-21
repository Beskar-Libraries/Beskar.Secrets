using System.Text.Json;
using System.Text.Json.Serialization;

namespace Beskar.Secrets.Contracts.Primitives;

/// <summary>
/// Fail-closed <see cref="JsonConverter{T}"/> for <see cref="SecretLease"/> that blocks accidental JSON serialization
/// into API responses, logs, or diagnostic dumps.
/// </summary>
public sealed class SecretLeaseJsonConverter : JsonConverter<SecretLease>
{
   /// <inheritdoc />
   public override SecretLease? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
      => throw new JsonException("Deserializing SecretLease directly from JSON is disallowed. Load secrets through ISecretVault.");

   /// <inheritdoc />
   public override void Write(Utf8JsonWriter writer, SecretLease value, JsonSerializerOptions options)
      => throw new JsonException("Serializing SecretLease to JSON is blocked to prevent accidental secret exfiltration.");
}
