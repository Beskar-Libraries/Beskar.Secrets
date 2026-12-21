using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Tests.Support;

public sealed class RecordingAuditSink : ISecretAuditSink
{
   private readonly Lock _gate = new();
   private readonly List<SecretAuditEvent> _events = [];

   public void Record(in SecretAuditEvent auditEvent)
   {
      lock (_gate)
      {
         _events.Add(auditEvent);
      }
   }

   public IReadOnlyList<SecretAuditEvent> Snapshot()
   {
      lock (_gate)
      {
         return [.. _events];
      }
   }
}
