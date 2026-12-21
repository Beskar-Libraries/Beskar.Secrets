using System.Text.Json;
using System.Text.Json.Serialization;

namespace Beskar.Secrets.Contracts.Primitives;

/// <summary>
/// Fail-closed <see cref="JsonConverter{T}"/> for <see cref="PinnedSecretBuffer"/> that blocks accidental JSON serialization.
/// </summary>
public sealed class PinnedSecretBufferJsonConverter : JsonConverter<PinnedSecretBuffer>
{
   /// <inheritdoc />
   public override PinnedSecretBuffer? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
      => throw new JsonException("Deserializing PinnedSecretBuffer directly from JSON is disallowed.");

   /// <inheritdoc />
   public override void Write(Utf8JsonWriter writer, PinnedSecretBuffer value, JsonSerializerOptions options)
      => throw new JsonException("Serializing PinnedSecretBuffer to JSON is blocked to prevent accidental secret exfiltration.");
}
