using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Microsoft.Extensions.Configuration;

namespace Beskar.Secrets.AspNetCore.Configuration;

/// <summary>
/// Live-reloading <see cref="ConfigurationProvider"/> backed by any <see cref="ISecretVault"/>.
/// Translates slash-delimited vault paths (<c>"payments/stripe"</c>) into <see cref="ConfigurationPath.KeyDelimiter"/>
/// keys (<c>"payments:stripe"</c>) and triggers <see cref="ConfigurationProvider.OnReload"/> when secrets rotate.
/// Secrets with a <see cref="SecretPutOptions.TimeToLive"/> are refreshed on vault mutation or reload events
/// and are not proactively evicted by a background timer when their TTL passively elapses.
/// </summary>
public sealed class BeskarSecretsConfigurationProvider : ConfigurationProvider, ISecretChangeObserver, IDisposable
{
   private readonly BeskarSecretsConfigurationSource _source;
   private readonly Lock _loadGate = new();
   private readonly Dictionary<string, HashSet<string>> _activeSecretsByConfigKey = new(StringComparer.OrdinalIgnoreCase);
   private readonly IDisposable? _subscription;
   private int _disposed;

   /// <summary>Initializes a new <see cref="BeskarSecretsConfigurationProvider"/>.</summary>
   public BeskarSecretsConfigurationProvider(BeskarSecretsConfigurationSource source)
   {
      ArgumentNullException.ThrowIfNull(source);
      ArgumentNullException.ThrowIfNull(source.Vault);

      _source = source;
      _subscription = source.ReloadOnChange ? source.Vault.Subscribe(this) : null;
   }

   /// <inheritdoc />
   public override void Load()
   {
      lock (_loadGate)
      {
         if (Volatile.Read(ref _disposed) != 0)
         {
            return;
         }

         var nextData = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
         _activeSecretsByConfigKey.Clear();
         var listResult = _source.Vault.ListNamesAsync(_source.Prefix).GetAwaiter().GetResult();

         if (listResult.IsSuccess)
         {
            var names = listResult.Success!;

            for (var i = 0; i < names.Count; i++)
            {
               var name = names[i];

               if (!MatchesPrefix(name, _source.Prefix))
               {
                  continue;
               }

               var readResult = _source.Vault.GetAsync(name).GetAwaiter().GetResult();

               if (readResult.Failed)
               {
                  continue;
               }

               using var entry = readResult.Success!;
               var configKey = MapToConfigurationKey(name);

               if (!string.IsNullOrEmpty(configKey))
               {
                  nextData[configKey] = entry.Lease.ExposeUtf8String();
                  TrackActiveSecretLocked(configKey, name);
               }
            }
         }

         Data = nextData;
      }
   }

   /// <inheritdoc />
   public void OnChanged(in SecretChangeEvent changeEvent)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      if (!MatchesPrefix(changeEvent.SecretName, _source.Prefix))
      {
         return;
      }

      var configKey = MapToConfigurationKey(changeEvent.SecretName);

      if (string.IsNullOrEmpty(configKey))
      {
         return;
      }

      var updated = false;

      lock (_loadGate)
      {
         if (Volatile.Read(ref _disposed) != 0)
         {
            return;
         }

         var nextData = new Dictionary<string, string?>(Data, StringComparer.OrdinalIgnoreCase);

         if (changeEvent.Kind == SecretChangeKind.SoftDeleted)
         {
            RemoveOrRestoreCollidingSecretLocked(nextData, configKey, changeEvent.SecretName);
            Data = nextData;
            updated = true;
         }
         else
         {
            var readResult = _source.Vault.GetAsync(changeEvent.SecretName).GetAwaiter().GetResult();

            if (readResult.IsSuccess)
            {
               using var entry = readResult.Success!;
               nextData[configKey] = entry.Lease.ExposeUtf8String();
               TrackActiveSecretLocked(configKey, changeEvent.SecretName);
            }
            else
            {
               RemoveOrRestoreCollidingSecretLocked(nextData, configKey, changeEvent.SecretName);
            }

            Data = nextData;
            updated = true;
         }
      }

      if (updated && Volatile.Read(ref _disposed) == 0)
      {
         OnReload();
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      _subscription?.Dispose();

      lock (_loadGate)
      {
         _activeSecretsByConfigKey.Clear();
         Data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
      }
   }

   private void TrackActiveSecretLocked(string configKey, string secretName)
   {
      if (!_activeSecretsByConfigKey.TryGetValue(configKey, out var names))
      {
         names = new HashSet<string>(StringComparer.Ordinal);
         _activeSecretsByConfigKey[configKey] = names;
      }

      names.Add(secretName);
   }

   private void RemoveOrRestoreCollidingSecretLocked(
      Dictionary<string, string?> nextData,
      string configKey,
      string removedSecretName)
   {
      if (_activeSecretsByConfigKey.TryGetValue(configKey, out var names))
      {
         names.Remove(removedSecretName);

         if (names.Count > 0)
         {
            List<string>? staleNames = null;

            foreach (var candidate in names)
            {
               var candidateRead = _source.Vault.GetAsync(candidate).GetAwaiter().GetResult();

               if (candidateRead.IsSuccess)
               {
                  using var entry = candidateRead.Success!;
                  nextData[configKey] = entry.Lease.ExposeUtf8String();

                  if (staleNames is not null)
                  {
                     for (var i = 0; i < staleNames.Count; i++)
                     {
                        names.Remove(staleNames[i]);
                     }
                  }

                  return;
               }

               staleNames ??= [];
               staleNames.Add(candidate);
            }

            _activeSecretsByConfigKey.Remove(configKey);
         }
         else
         {
            _activeSecretsByConfigKey.Remove(configKey);
         }
      }

      nextData.Remove(configKey);
   }

   private static bool MatchesPrefix(string secretName, string? prefix)
   {
      if (string.IsNullOrEmpty(prefix))
      {
         return true;
      }

      if (!secretName.StartsWith(prefix, StringComparison.Ordinal))
      {
         return false;
      }

      if (prefix.EndsWith('/'))
      {
         return true;
      }

      return secretName.Length == prefix.Length || secretName[prefix.Length] == '/';
   }

   private string MapToConfigurationKey(string secretName)
   {
      var key = secretName;

      if (_source.StripPrefix
         && !string.IsNullOrEmpty(_source.Prefix)
         && key.StartsWith(_source.Prefix, StringComparison.Ordinal))
      {
         key = key[_source.Prefix.Length..];
      }

      return key.Trim('/').Replace("/", ConfigurationPath.KeyDelimiter, StringComparison.Ordinal);
   }
}
