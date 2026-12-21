using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Diagnostics;

/// <summary>
/// Lightweight delegate-backed <see cref="ISecretAuditSink"/> for forwarding secret access and key-lifecycle events
/// into custom logging or telemetry pipelines without throwing on caller errors.
/// </summary>
public sealed class DelegateSecretAuditSink : ISecretAuditSink
{
   private readonly Action<SecretAuditEvent> _handler;

   /// <summary>Initializes a new <see cref="DelegateSecretAuditSink"/>.</summary>
   public DelegateSecretAuditSink(Action<SecretAuditEvent> handler)
   {
      ArgumentNullException.ThrowIfNull(handler);
      _handler = handler;
   }

   /// <inheritdoc />
   public void Record(in SecretAuditEvent auditEvent)
   {
      try
      {
         _handler(auditEvent);
      }
      catch
      {
      }
   }
}
