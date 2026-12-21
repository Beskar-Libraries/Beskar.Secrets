using System.Diagnostics;
using System.Globalization;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.Contracts.Models;

/// <summary>
/// Disposable secret read result pairing <see cref="SecretMetadata"/> with a memory-safe <see cref="SecretLease"/>.
/// </summary>
[DebuggerDisplay("{Metadata.Name} v{Metadata.Version} [REDACTED]")]
public sealed class SecretEntry : IDisposable
{
   /// <summary>Initializes a new <see cref="SecretEntry"/>.</summary>
   public SecretEntry(SecretMetadata metadata, SecretLease lease)
   {
      ArgumentNullException.ThrowIfNull(lease);

      Metadata = metadata;
      Lease = lease;
   }

   /// <summary>Gets the non-sensitive metadata for this secret version.</summary>
   public SecretMetadata Metadata { get; }

   /// <summary>Gets the memory-safe secret lease. Disposing this entry disposes and zeroes the lease.</summary>
   public SecretLease Lease { get; }

   /// <summary>Returns a redacted representation safe for logging.</summary>
   public override string ToString()
      => $"{Metadata.Name} v{Metadata.Version.ToString(CultureInfo.InvariantCulture)} [REDACTED]";

   /// <inheritdoc />
   public void Dispose() => Lease.Dispose();
}
