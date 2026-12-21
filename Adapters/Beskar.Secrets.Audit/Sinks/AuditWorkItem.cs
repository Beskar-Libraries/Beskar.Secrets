using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Audit.Sinks;

internal readonly record struct AuditWorkItem(
   SecretAuditEvent Event,
   string ActorId,
   string ScopeId,
   TaskCompletionSource? FlushBarrier);
