using Beskar.Secrets.Contracts.Interfaces;
using Microsoft.Extensions.Configuration;

namespace Beskar.Secrets.AspNetCore.Configuration;

/// <summary>
/// <see cref="IConfigurationSource"/> exposing secrets from an <see cref="ISecretVault"/> to standard
/// ASP.NET Core <see cref="IConfiguration"/> and <c>IOptionsMonitor&lt;T&gt;</c> with automatic live reload.
/// </summary>
public sealed class BeskarSecretsConfigurationSource : IConfigurationSource
{
   /// <summary>Gets or sets the backing secret vault.</summary>
   public required ISecretVault Vault { get; init; }

   /// <summary>Gets or sets an optional vault path prefix filter (for example, <c>"app/"</c>).</summary>
   public string? Prefix { get; init; }

   /// <summary>Gets or sets whether <see cref="Prefix"/> is stripped from resulting configuration keys. Defaults to <see langword="false"/>.</summary>
   public bool StripPrefix { get; init; }

   /// <summary>Gets or sets whether live reload notifications via <see cref="ISecretVault.Subscribe"/> are enabled. Defaults to <see langword="true"/>.</summary>
   public bool ReloadOnChange { get; init; } = true;

   /// <inheritdoc />
   public IConfigurationProvider Build(IConfigurationBuilder builder)
      => new BeskarSecretsConfigurationProvider(this);
}
