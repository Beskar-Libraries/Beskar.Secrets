using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Secrets.KeyProviders.Providers;

/// <summary>
/// Ordered fallback chain of <see cref="IRootKeyProvider"/> implementations (for example, try KMS auto-unseal,
/// then systemd credential file, then environment variable). Fails closed if no provider succeeds.
/// </summary>
public sealed class CompositeRootKeyProvider : IRootKeyProvider
{
   private readonly IRootKeyProvider[] _providers;

   /// <summary>Initializes a new <see cref="CompositeRootKeyProvider"/> with at least one underlying provider.</summary>
   public CompositeRootKeyProvider(IEnumerable<IRootKeyProvider> providers)
   {
      ArgumentNullException.ThrowIfNull(providers);

      _providers = [.. providers];

      if (_providers.Length == 0)
      {
         throw new ArgumentException("At least one root key provider must be supplied.", nameof(providers));
      }

      for (var i = 0; i < _providers.Length; i++)
      {
         ArgumentNullException.ThrowIfNull(_providers[i], nameof(providers));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<SecretLease, SecretError>> LoadRootKeyAsync(CancellationToken ct = default)
   {
      var lastError = SecretError.Create(SecretErrorCode.NotFound, "No root key provider succeeded.");

      for (var i = 0; i < _providers.Length; i++)
      {
         var result = await _providers[i].LoadRootKeyAsync(ct).ConfigureAwait(false);

         if (result.IsSuccess)
         {
            return result;
         }

         lastError = result.Error;
      }

      return new(lastError);
   }
}
