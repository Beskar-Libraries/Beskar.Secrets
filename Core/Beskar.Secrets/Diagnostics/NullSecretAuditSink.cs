using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Diagnostics;

/// <summary>
/// Default no-op <see cref="ISecretAuditSink"/> implementation.
/// </summary>
public sealed class NullSecretAuditSink : ISecretAuditSink
{
   /// <summary>Gets the shared singleton instance.</summary>
   public static NullSecretAuditSink Instance { get; } = new();

   private NullSecretAuditSink()
   {
   }

   /// <inheritdoc />
   public void Record(in SecretAuditEvent auditEvent)
   {
   }
}
