using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace Beskar.Secrets.Diagnostics;

/// <summary>
/// Built-in <see cref="Meter"/> counters for observing secret access, envelope crypto, key lifecycle, and safety-guard events.
/// </summary>
public static class SecretMetrics
{
   /// <summary>Meter name emitted by <c>Beskar.Secrets</c>.</summary>
   public const string MeterName = "Beskar.Secrets";

   private static readonly Meter Meter = new(MeterName, "11.0.0");

   private static readonly Counter<long> EncryptionsCounter = Meter.CreateCounter<long>(
      "beskar.secrets.envelope.encryptions",
      unit: "{operation}",
      description: "Total envelope encryption operations.");

   private static readonly Counter<long> DecryptionsCounter = Meter.CreateCounter<long>(
      "beskar.secrets.envelope.decryptions",
      unit: "{operation}",
      description: "Total envelope decryption operations.");

   private static readonly Counter<long> RewrapsCounter = Meter.CreateCounter<long>(
      "beskar.secrets.envelope.rewraps",
      unit: "{operation}",
      description: "Total envelope DEK re-wrap operations.");

   private static readonly Counter<long> VaultReadsCounter = Meter.CreateCounter<long>(
      "beskar.secrets.vault.reads",
      unit: "{operation}",
      description: "Total vault secret read operations.");

   private static readonly Counter<long> VaultWritesCounter = Meter.CreateCounter<long>(
      "beskar.secrets.vault.writes",
      unit: "{operation}",
      description: "Total vault secret write operations.");

   private static readonly Counter<long> KeyRotationsCounter = Meter.CreateCounter<long>(
      "beskar.secrets.keys.rotations",
      unit: "{operation}",
      description: "Total key version rotations.");

   private static readonly Counter<long> AuthFailuresCounter = Meter.CreateCounter<long>(
      "beskar.secrets.auth.failures",
      unit: "{failure}",
      description: "Total AEAD, MAC, ACL, or vault unseal authentication failures.");

   private static readonly Counter<long> GuardedOperationsCounter = Meter.CreateCounter<long>(
      "beskar.secrets.guards.triggered",
      unit: "{event}",
      description: "Total destructive or unsafe operations blocked by built-in safety guards.");

   /// <summary>Records an envelope encryption operation.</summary>
   public static void RecordEncryption(string algorithm, bool succeeded)
   {
      var tags = new TagList
      {
         { "algorithm", algorithm },
         { "result", succeeded ? "ok" : "error" }
      };

      EncryptionsCounter.Add(1, tags);
   }

   /// <summary>Records an envelope decryption operation.</summary>
   public static void RecordDecryption(string algorithm, bool succeeded)
   {
      var tags = new TagList
      {
         { "algorithm", algorithm },
         { "result", succeeded ? "ok" : "error" }
      };

      DecryptionsCounter.Add(1, tags);
   }

   /// <summary>Records an envelope DEK re-wrap operation.</summary>
   public static void RecordRewrap(bool succeeded)
   {
      var tags = new TagList { { "result", succeeded ? "ok" : "error" } };
      RewrapsCounter.Add(1, tags);
   }

   /// <summary>Records a vault read operation.</summary>
   public static void RecordVaultRead(bool hit)
   {
      var tags = new TagList { { "result", hit ? "hit" : "miss" } };
      VaultReadsCounter.Add(1, tags);
   }

   /// <summary>Records a vault write operation.</summary>
   public static void RecordVaultWrite(bool succeeded)
   {
      var tags = new TagList { { "result", succeeded ? "ok" : "error" } };
      VaultWritesCounter.Add(1, tags);
   }

   /// <summary>Records a key rotation operation.</summary>
   public static void RecordKeyRotation(string keyName)
   {
      var tags = new TagList { { "key", keyName } };
      KeyRotationsCounter.Add(1, tags);
   }

   /// <summary>Records a cryptographic, ACL, or vault authentication failure.</summary>
   public static void RecordAuthFailure(string reason)
   {
      var tags = new TagList { { "reason", reason } };
      AuthFailuresCounter.Add(1, tags);
   }

   /// <summary>Records an unsafe operation blocked by a built-in safety guard.</summary>
   public static void RecordGuardedOperation(string reason)
   {
      var tags = new TagList { { "reason", reason } };
      GuardedOperationsCounter.Add(1, tags);
   }
}
