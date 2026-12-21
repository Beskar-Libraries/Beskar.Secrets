using System.Globalization;
using Beskar.Secrets.Contracts.Enums;

namespace Beskar.Secrets.Contracts.Primitives;

/// <summary>
/// Structured, non-sensitive error value returned by secret and cryptographic operations.
/// </summary>
/// <param name="Code">Machine-readable failure category.</param>
/// <param name="Message">Concise diagnostic message free of secret material.</param>
public readonly record struct SecretError(SecretErrorCode Code, string Message)
{
   /// <summary>Creates an error with the specified code and message.</summary>
   public static SecretError Create(SecretErrorCode code, string message) => new(code, message);

   /// <summary>Creates a <see cref="SecretErrorCode.NotFound"/> error.</summary>
   public static SecretError NotFound(string secretName)
      => new(SecretErrorCode.NotFound, $"Secret '{secretName}' was not found.");

   /// <summary>Creates a <see cref="SecretErrorCode.KeyNotFound"/> error.</summary>
   public static SecretError KeyNotFound(string keyName, uint? version = null)
      => version.HasValue
         ? new(SecretErrorCode.KeyNotFound, $"Key '{keyName}' version {version.Value.ToString(CultureInfo.InvariantCulture)} was not found.")
         : new(SecretErrorCode.KeyNotFound, $"Key '{keyName}' was not found.");

   /// <summary>Creates a <see cref="SecretErrorCode.AuthenticationFailed"/> error.</summary>
   public static SecretError AuthenticationFailed(string message = "Ciphertext authentication failed.")
      => new(SecretErrorCode.AuthenticationFailed, message);

   /// <summary>Creates a <see cref="SecretErrorCode.VaultSealed"/> error.</summary>
   public static SecretError VaultSealed(string message = "Vault is sealed. Unseal it before accessing secrets or keys.")
      => new(SecretErrorCode.VaultSealed, message);

   /// <summary>Creates a <see cref="SecretErrorCode.InvalidArgument"/> error.</summary>
   public static SecretError InvalidArgument(string message)
      => new(SecretErrorCode.InvalidArgument, message);

   /// <summary>Creates a <see cref="SecretErrorCode.VersionConflict"/> error.</summary>
   public static SecretError VersionConflict(string message)
      => new(SecretErrorCode.VersionConflict, message);

   /// <summary>Creates a <see cref="SecretErrorCode.AccessDenied"/> error.</summary>
   public static SecretError AccessDenied(string message)
      => new(SecretErrorCode.AccessDenied, message);

   /// <summary>Creates a <see cref="SecretErrorCode.CorruptedData"/> error.</summary>
   public static SecretError CorruptedData(string message)
      => new(SecretErrorCode.CorruptedData, message);

   /// <summary>Creates a <see cref="SecretErrorCode.StorageFailure"/> error.</summary>
   public static SecretError StorageFailure(string message)
      => new(SecretErrorCode.StorageFailure, message);

   /// <summary>Creates a <see cref="SecretErrorCode.OperationGuarded"/> error.</summary>
   public static SecretError OperationGuarded(string message)
      => new(SecretErrorCode.OperationGuarded, message);

   /// <inheritdoc />
   public override string ToString() => $"{Code.ToFastString()}: {Message}";
}
