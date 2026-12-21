using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Contracts.Interfaces;

/// <summary>
/// Receives structured secret access and key lifecycle events for auditing pipelines such as <c>Beskar.Audit</c>.
/// </summary>
public interface ISecretAuditSink
{
   /// <summary>Records an audit event. Implementations must not throw or leak sensitive data.</summary>
   public void Record(in SecretAuditEvent auditEvent);
}
