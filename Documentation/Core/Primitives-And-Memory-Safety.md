# Primitives & Memory Safety

`Beskar.Secrets.Contracts` provides memory-safe primitives designed to keep sensitive key material out of logs, debuggers, JSON serializers, and swap files.

## `SecretLease`

`SecretLease` owns sensitive bytes backed by a pooled `Beskar.Memory.Owners.MemoryOwner<byte>`:

- **Deterministic zeroing**: `Dispose()` calls `CryptographicOperations.ZeroMemory` before returning the buffer to the pool, and a defense-in-depth finalizer zeroes leaked buffers if a caller forgets to dispose a lease.
- **Redacted formatting**: `ToString()` always returns `"[REDACTED]"` and `[DebuggerDisplay]` reports only the byte length.
- **Fail-closed JSON**: Decorated with `[JsonConverter(typeof(SecretLeaseJsonConverter))]`, which throws `JsonException` on any serialization or deserialization attempt.
- **Constant-time comparison**: `FixedTimeEquals(ReadOnlySpan<byte>)` and `FixedTimeEquals(SecretLease)` delegate to `CryptographicOperations.FixedTimeEquals`.
- **Span-first consumption**: Prefer `AsSpan()`, `AsMemory()`, `AsSecretBytes()`, or `TryCopyTo(Span<byte>, out int)` over `ExposeUtf8String()` on hot paths to avoid immutable `string` allocations on the managed heap.

```csharp
using var lease = SecretLease.CreateRandom(32);

if (lease.FixedTimeEquals(expectedBytes))
{
   Span<byte> work = stackalloc byte[32];
   lease.TryCopyTo(work, out _);
   CryptographicOperations.ZeroMemory(work);
}
```

## `PinnedSecretBuffer`

`PinnedSecretBuffer` allocates native unmanaged memory (`NativeMemory.AllocZeroed`) for long-lived cryptographic keys (vault master keys, sealing epochs, unseal KEKs, DPAPI entropy, HMAC keys):

- **No GC relocation**: Unmanaged memory is never copied or compacted by the .NET garbage collector.
- **Best-effort OS memory locking with page refcounting**: When `attemptOsLock: true`, invokes `VirtualLock` on Windows or `mlock` on Unix and reference-counts shared OS pages so disposing one buffer never unlocks active keys co-located on the same page; `IsOsLocked` reports whether the OS lock succeeded.
- **Deterministic zeroing & free**: `Dispose()` zeroes the entire native region via `CryptographicOperations.ZeroMemory`, unlocks the OS pages if locked, and frees the allocation.
- **Fail-closed JSON & redaction**: Throws `JsonException` on serialization (`PinnedSecretBufferJsonConverter`) and returns `"[REDACTED]"` from `ToString()`.

## `SecretBytes`

`SecretBytes` is a stack-only `readonly ref struct` wrapping `ReadOnlySpan<byte>` for passing secret views into cryptographic APIs without heap allocation, exposing `FixedTimeEquals` and redacted `ToString()`.

## `SecretError` & `Result<T, SecretError>`

All vault, key-ring, and cryptographic operations return `Beskar.Memory.Results.Result<TSuccess, SecretError>` or `VoidResult<SecretError>` instead of throwing exceptions for routine operational errors (`NotFound`, `AccessDenied`, `AuthenticationFailed`, `VersionConflict`, `VaultSealed`, `KeyRevoked`, `KeyExpired`, `RollbackDetected`, `OperationGuarded`).

`SecretErrorCode` is decorated with `[FastEnum]` (`Beskar.Memory.Code.EnumGenerator`) for zero-allocation `.ToFastString()` and `.IsFastDefined()` checks.
