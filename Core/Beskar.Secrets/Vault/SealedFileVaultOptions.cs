using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Keys;

namespace Beskar.Secrets.Vault;

/// <summary>
/// Configuration options for a single-exe crash-safe <see cref="SealedFileVault"/>.
/// </summary>
public sealed class SealedFileVaultOptions
{
   /// <summary>Gets or sets the target path of the encrypted vault file (<c>.bskv</c>).</summary>
   public required string FilePath { get; init; }

   /// <summary>Gets or sets the AEAD cipher used to seal the vault file. Defaults to <see cref="CipherAlgorithm.Aes256Gcm"/>.</summary>
   public CipherAlgorithm Algorithm { get; init; } = CipherAlgorithm.Aes256Gcm;

   /// <summary>Gets or sets the PBKDF2-SHA512 iteration count when sealing or unsealing with a passphrase.</summary>
   public int PassphraseIterations { get; init; } = KeyDerivation.DefaultPassphraseIterations;

   /// <summary>
   /// Gets or sets the maximum PBKDF2-SHA512 iteration count accepted from a vault file header during passphrase unseal.
   /// Prevents pre-authentication CPU exhaustion from tampered vault headers. Defaults to 2,000,000.
   /// </summary>
   public int MaxAcceptedPassphraseIterations { get; init; } = 2_000_000;

   /// <summary>Gets or sets the maximum consecutive failed unseal attempts before enforcing a temporary lockout. Defaults to 5.</summary>
   public int MaxFailedUnsealAttempts { get; init; } = 5;

   /// <summary>Gets or sets the lockout cooldown duration after exceeding <see cref="MaxFailedUnsealAttempts"/>. Defaults to 30 seconds.</summary>
   public TimeSpan UnsealLockoutDuration { get; init; } = TimeSpan.FromSeconds(30);

   /// <summary>Gets or sets an optional minimum acceptable file generation number for anti-rollback protection during unseal.</summary>
   public ulong MinimumExpectedGeneration { get; init; }

   /// <summary>Gets or sets the <see cref="TimeProvider"/> used for timestamps, TTL checks, and lockout windows.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

   /// <summary>
   /// Gets or sets a value indicating whether each atomic commit preserves the immediately preceding
   /// verified vault file as <c>&lt;FilePath&gt;.bak</c> via atomic replace. Defaults to <see langword="true"/>.
   /// </summary>
   public bool MaintainBackupFile { get; init; } = true;

   /// <summary>Gets or sets the audit sink notified of vault lifecycle and access events.</summary>
   public ISecretAuditSink AuditSink { get; init; } = NullSecretAuditSink.Instance;
}
