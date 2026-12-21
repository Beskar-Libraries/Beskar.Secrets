# Security Policy

## Supported Versions

We actively provide security updates for the latest major release of `Beskar.Secrets`.

## Reporting a Vulnerability

We take the security of `Beskar.Secrets` seriously. If you discover a potential cryptographic, memory-safety, or access-control vulnerability, please do not disclose it publicly via GitHub issues. Instead, follow this process:

1. **Private Report:** Submit a private vulnerability report via [GitHub Security Advisories](https://github.com/Beskar-Libraries/Beskar.Secrets/security/advisories/new).
2. **Details to Include:**
   * A description of the issue and affected package(s).
   * Potential impact and attack vector.
   * Steps to reproduce or a minimal Proof of Concept (PoC).
3. **Response Time:** You can expect an acknowledgment of your report within 48-72 hours.

## Our Approach to Security Changes

As with all contributions to this project:
* The maintainer reserves the **exclusive right** to determine if a reported issue constitutes a security vulnerability.
* We reserve the right to accept, reject, or modify any proposed security patches or PRs.
* Any security-related PRs submitted without prior private discussion may be closed to prevent public disclosure of the exploit.

## Best Practices for Users

When deploying **Beskar.Secrets** in production:
* Protect root unseal credentials using a hardware KMS/HSM, Windows DPAPI, or an M-of-N Shamir quorum, and maintain offline-tested disaster recovery backups.
* Use `AutoUnsealRootKeyProvider.OpenExisting(...)` on cluster worker nodes so nodes never generate divergent local root keys.
* Always verify zero stored envelopes reference an old key version before revoking or destroying it.
* During `SyncedSecretVault` sealing-epoch rotation, finish promoting all cluster nodes to the new epoch before running `CompactAsync()` and `RetireSealingEpochSafeAsync(oldEpoch)` so no peer commits an in-flight row under the retired epoch.
* Keep `allowInsecureHttp: false` (the default) on HTTP KMS protocols in production, and require a minimum 16-byte (ideally 32-byte) `HmacKey` on `MqttSecretInvalidationBus`.
* When calling `ChunkedStreamProtector.DecryptAsync`, always discard or truncate `destination` if decryption fails (chunks are streamed incrementally and partial plaintext may precede a tampered later chunk or trailing bytes).
* Run the Roslyn source generator within a controlled build environment and keep packages up to date.

---
*Thank you for helping keep Beskar.Secrets secure.*
