using Beskar.Audit.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Audit.Options;

/// <summary>
/// Configuration options controlling how <c>Beskar.Secrets</c> lifecycle, access, and security events
/// are recorded into <c>Beskar.Audit</c>.
/// </summary>
public sealed class SecretAuditOptions
{
   /// <summary>Gets or sets the audit event category. Defaults to <c>"Secrets"</c>.</summary>
   public string Category { get; set; } = "Secrets";

   /// <summary>Gets or sets the audit scope type. Defaults to <c>"secrets"</c>.</summary>
   public string ScopeType { get; set; } = "secrets";

   /// <summary>Gets or sets the default audit scope identifier (for example, vault name or tenant ID). Defaults to <c>"default"</c>.</summary>
   public string ScopeId { get; set; } = "default";

   /// <summary>Gets or sets the fallback actor identifier when <see cref="ActorResolver"/> is unset or returns <see langword="null"/>. Defaults to <c>"system"</c>.</summary>
   public string DefaultActorId { get; set; } = "system";

   /// <summary>Gets or sets the maximum number of buffered audit events awaiting asynchronous dispatch. Defaults to 8192.</summary>
   public int MaxQueuedEvents { get; set; } = 8_192;

   /// <summary>Gets or sets whether successful secret read events are forwarded to <c>Beskar.Audit</c>. Failed reads and denials are always audited. Defaults to <see langword="true"/>.</summary>
   public bool AuditSuccessfulReads { get; set; } = true;

   /// <summary>Gets or sets whether successful envelope encrypt, decrypt, and rewrap events are forwarded. Failures are always audited. Defaults to <see langword="true"/>.</summary>
   public bool AuditSuccessfulCryptoOperations { get; set; } = true;

   /// <summary>Gets or sets the severity recorded for successful secret reads. Defaults to <see cref="AuditSeverity.Info"/>.</summary>
   public AuditSeverity ReadSeverity { get; set; } = AuditSeverity.Info;

   /// <summary>Gets or sets the severity recorded for successful envelope encryption and decryption operations. Defaults to <see cref="AuditSeverity.Trace"/>.</summary>
   public AuditSeverity CryptoSeverity { get; set; } = AuditSeverity.Trace;

   /// <summary>Gets or sets the severity recorded for routine secret writes, undeletes, key creations, key rotations, unseals, and compactions. Defaults to <see cref="AuditSeverity.Notice"/>.</summary>
   public AuditSeverity MutationSeverity { get; set; } = AuditSeverity.Notice;

   /// <summary>Gets or sets the severity recorded for permanent secret destructions, key revocations, master key rotations, and cluster epoch retirements. Defaults to <see cref="AuditSeverity.Critical"/>.</summary>
   public AuditSeverity DestructiveSeverity { get; set; } = AuditSeverity.Critical;

   /// <summary>Gets or sets the severity recorded when a built-in safety guard blocks a destructive operation. Defaults to <see cref="AuditSeverity.Warning"/>.</summary>
   public AuditSeverity GuardedOperationSeverity { get; set; } = AuditSeverity.Warning;

   /// <summary>Gets or sets the severity recorded for access denials, unseal failures, rollbacks, lockouts, and authentication failures. Defaults to <see cref="AuditSeverity.Security"/>.</summary>
   public AuditSeverity SecuritySeverity { get; set; } = AuditSeverity.Security;

   /// <summary>
   /// Gets or sets an optional delegate evaluated synchronously on the calling thread to capture the active actor
   /// identifier (for example, from an ambient principal or request context) before asynchronous audit dispatch.
   /// </summary>
   public Func<SecretAuditEvent, string?>? ActorResolver { get; set; }

   /// <summary>
   /// Gets or sets an optional delegate evaluated synchronously on the calling thread to capture the active audit
   /// scope identifier (for example, tenant or vault name) before asynchronous audit dispatch.
   /// </summary>
   public Func<SecretAuditEvent, string?>? ScopeIdResolver { get; set; }

   /// <summary>
   /// Gets or sets an optional delegate producing a custom human-readable audit message for a <see cref="SecretAuditEvent"/>.
   /// When <see langword="null"/> or returning <see langword="null"/>, the built-in secret-free message is used.
   /// </summary>
   public Func<SecretAuditEvent, string?>? MessageFormatter { get; set; }

   /// <summary>Gets or sets an optional callback notified if the underlying <c>IAuditRecorder</c> throws during background dispatch.</summary>
   public Action<Exception>? OnRecorderException { get; set; }

   /// <summary>Gets or sets an optional callback notified if an audit event is dropped due to queue saturation.</summary>
   public Action<SecretAuditEvent>? OnEventDropped { get; set; }
}
