using System.Globalization;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;

namespace Beskar.Secrets.Keys;

/// <summary>
/// Epoch-versioned sealing key ring supporting 2-phase zero-downtime rolling key rotation
/// across database-synced cluster nodes.
/// </summary>
public sealed class EpochSealingKeyRing : IDisposable
{
   private readonly Lock _gate = new();
   private readonly Dictionary<uint, PinnedSecretBuffer> _epochs = [];
   private readonly HashSet<uint> _retiredEpochs = [];
   private uint _currentEpoch;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="EpochSealingKeyRing"/> seeded with an initial active epoch key.</summary>
   public EpochSealingKeyRing(ReadOnlySpan<byte> initialSealingKey, uint initialEpoch = 1)
   {
      if (initialSealingKey.Length != AeadCipher.KeySizeBytes)
      {
         throw new ArgumentException("Sealing key must be exactly 32 bytes.", nameof(initialSealingKey));
      }

      if (initialEpoch == 0)
      {
         throw new ArgumentOutOfRangeException(nameof(initialEpoch), "Initial epoch must be at least 1.");
      }

      _epochs[initialEpoch] = PinnedSecretBuffer.CopyFrom(initialSealingKey, attemptOsLock: true);
      _currentEpoch = initialEpoch;
   }

   /// <summary>Gets the currently active epoch identifier used to encrypt new records.</summary>
   public uint CurrentEpoch
   {
      get
      {
         lock (_gate)
         {
            ThrowIfDisposed();
            return _currentEpoch;
         }
      }
   }

   /// <summary>
   /// Registers a new epoch key. Pass <paramref name="promoteToCurrent"/> = <see langword="false"/> during Phase 1
   /// of a rolling cluster rotation so all nodes can decrypt the new epoch before any writer promotes it.
   /// </summary>
   public VoidResult<SecretError> RegisterEpoch(
      uint epoch,
      ReadOnlySpan<byte> sealingKey,
      bool promoteToCurrent = true)
   {
      if (sealingKey.Length != AeadCipher.KeySizeBytes)
      {
         return new(SecretError.InvalidArgument("Sealing key must be exactly 32 bytes."));
      }

      if (epoch == 0)
      {
         return new(SecretError.InvalidArgument("Epoch must be greater than zero."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_retiredEpochs.Contains(epoch))
         {
            return new(SecretError.OperationGuarded($"Sealing epoch {epoch.ToString(CultureInfo.InvariantCulture)} has been retired and cannot be re-registered."));
         }

         if (_epochs.ContainsKey(epoch))
         {
            return new(SecretError.VersionConflict($"Sealing epoch {epoch.ToString(CultureInfo.InvariantCulture)} already exists."));
         }

         if (promoteToCurrent && epoch < _currentEpoch)
         {
            return new(SecretError.OperationGuarded(
               $"Refusing to downgrade active sealing epoch from {_currentEpoch.ToString(CultureInfo.InvariantCulture)} to {epoch.ToString(CultureInfo.InvariantCulture)}."));
         }

         _epochs[epoch] = PinnedSecretBuffer.CopyFrom(sealingKey, attemptOsLock: true);

         if (promoteToCurrent && epoch > _currentEpoch)
         {
            _currentEpoch = epoch;
         }

         return new();
      }
   }

   /// <summary>Promotes a previously registered epoch to be the active sealing epoch for new writes (Phase 2 of rolling rotation).</summary>
   public VoidResult<SecretError> PromoteEpoch(uint epoch)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_epochs.ContainsKey(epoch))
         {
            return new(SecretError.Create(
               SecretErrorCode.InvalidEpoch,
               $"Sealing epoch {epoch.ToString(CultureInfo.InvariantCulture)} is not registered."));
         }

         if (epoch < _currentEpoch)
         {
            return new(SecretError.OperationGuarded(
               $"Refusing to downgrade active sealing epoch from {_currentEpoch.ToString(CultureInfo.InvariantCulture)} to {epoch.ToString(CultureInfo.InvariantCulture)}."));
         }

         _currentEpoch = epoch;
         return new();
      }
   }

   /// <summary>Retires and securely zeroes an inactive historical epoch once all old records have been migrated or compacted.</summary>
   public VoidResult<SecretError> RetireEpoch(uint epoch)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         if (epoch == _currentEpoch)
         {
            return new(SecretError.OperationGuarded("Cannot retire the currently active sealing epoch."));
         }

         if (!_epochs.Remove(epoch, out var lease))
         {
            return new(SecretError.Create(
               SecretErrorCode.InvalidEpoch,
               $"Sealing epoch {epoch.ToString(CultureInfo.InvariantCulture)} is not registered."));
         }

         _retiredEpochs.Add(epoch);
         lease.Dispose();
         return new();
      }
   }

   /// <summary>Exports the currently active epoch identifier and 32-byte key into <paramref name="destination"/>.</summary>
   public Result<uint, SecretError> ExportCurrentKey(Span<byte> destination)
   {
      if (destination.Length < AeadCipher.KeySizeBytes)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Destination buffer must be at least 32 bytes."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_epochs.TryGetValue(_currentEpoch, out var lease))
         {
            return new(SecretError.Create(SecretErrorCode.InvalidEpoch, "No active sealing epoch is registered."));
         }

         lease.AsSpan().CopyTo(destination);
         return new(_currentEpoch);
      }
   }

   /// <summary>Exports a specific registered epoch key into <paramref name="destination"/>.</summary>
   public VoidResult<SecretError> ExportEpochKey(uint epoch, Span<byte> destination)
   {
      if (destination.Length < AeadCipher.KeySizeBytes)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Destination buffer must be at least 32 bytes."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_epochs.TryGetValue(epoch, out var lease))
         {
            return new(SecretError.Create(
               SecretErrorCode.InvalidEpoch,
               $"Sealing epoch {epoch.ToString(CultureInfo.InvariantCulture)} is not registered on this node."));
         }

         lease.AsSpan().CopyTo(destination);
         return new();
      }
   }

   /// <summary>Creates an independent deep copy of this key ring preserving the active epoch.</summary>
   public EpochSealingKeyRing Clone()
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         var ordered = new List<uint>(_epochs.Keys);
         ordered.Sort();

         var first = ordered[0];
         var clone = new EpochSealingKeyRing(_epochs[first].AsSpan(), first);

         try
         {
            for (var i = 1; i < ordered.Count; i++)
            {
               var epoch = ordered[i];
               clone.RegisterEpoch(epoch, _epochs[epoch].AsSpan(), promoteToCurrent: false);
            }

            foreach (var retired in _retiredEpochs)
            {
               clone._retiredEpochs.Add(retired);
            }

            clone.PromoteEpoch(_currentEpoch);
            return clone;
         }
         catch
         {
            clone.Dispose();
            throw;
         }
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      lock (_gate)
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;

         foreach (var lease in _epochs.Values)
         {
            lease.Dispose();
         }

         _epochs.Clear();
      }
   }

   private void ThrowIfDisposed()
   {
      if (_disposed)
      {
         throw new ObjectDisposedException(nameof(EpochSealingKeyRing));
      }
   }
}
