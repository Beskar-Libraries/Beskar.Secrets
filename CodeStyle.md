# C# Code Style & Architecture Guidelines

This document defines the mandatory coding style, security, performance, and architecture guidelines for the `Beskar.Secrets` repository.

## File & Type Organization
* **Strictly One Type Per File**: Never declare more than one top-level type (`class`, `struct`, `record`, `record struct`, `interface`, `enum`, or `delegate`) in a single `.cs` file. Small spec models, records, attributes, exceptions, and enums must each reside in their own dedicated file.
* **File Naming**: Every `.cs` file must match the name of the type it declares. Partial types split by responsibility must use `<TypeName>.<Responsibility>.cs`.
* **File-Scoped Namespaces & Clean `using` Directives**: Always use file-scoped namespaces (for example, `namespace Beskar.Secrets.Crypto;`). Never inline long namespace prefixes on type names; import namespaces with `using` directives instead.

## Indentation & Spacing
* **3-Space Indentation**: Always use exactly **3 spaces** for indentation across C# files and generated source output. Never use tabs or 4 spaces.
* **Line Endings**: Use LF (`\n`), UTF-8 without BOM, no trailing whitespace, and a final trailing newline (as enforced by `.editorconfig`).
* **Clean Vertical Spacing & Logical Blocks (No Code Blobs)**: Give code clean visual breathing room by separating distinct conceptual sections with a single blank line; never stack unrelated operations into a dense wall of code:
   * **General Methods**: Separate guard/validation checks, setup/arrange, distinct processing phases, control-flow blocks (`if`/`for`/`foreach`/`switch`/`try`), cleanup, and `return` statements with a single blank line.
   * **Fluent & Declarative Builders**: In DI registrations and builder chains, separate each distinct concern with a single blank line.
   * **Consistent Rhythm**: Use a single blank line between groups (never multiple consecutive blank lines) and avoid leading/trailing blank lines directly inside `{` or `}`.

## Code Clarity & C# Language Features
* **Precise & Self-Explaining**: Code must be expressive, readable, and clean. Type, method, and variable names should clearly state their intent.
* **Sharp XML Comments**: Document public APIs with sharp, concise, focused XML comments. For members (methods, constructors, properties, fields, enum members, indexers, events, finalizers), write single-line `<summary>` comments on one line (`/// <summary>Gets the item count.</summary>`). Keep multi-line `<summary>` blocks for top-level type declarations (and for member summaries that genuinely span multiple lines). Avoid verbose boilerplate descriptions.
* **Implicit Typing (`var`)**: Prefer `var` for local variable declarations whenever the type is clear.
* **Explicit `public` in Interfaces**: Always write an explicit `public` access modifier on every interface member (methods, properties, indexers, events, and `static abstract` members).
* **Extension Blocks (`extension(...)`)**: Always declare extension methods and properties using C# 14 `extension(...)` blocks rather than legacy `this T` extension method parameters.
* **Explicit Culture / `IFormatProvider`**: Always pass `CultureInfo.InvariantCulture` (or an explicit `IFormatProvider`) to `Parse`, `TryParse`, `ToString`, `TryFormat`, and formatting APIs whenever an overload accepts one; never pass `null` or depend on ambient thread culture.
* **Collection Expressions**: Prefer C# collection expressions (`[1, 2, 3]`, `[]`) over array creation expressions (`new int[] { 1, 2, 3 }`, `new[] { 1, 2, 3 }`, or `Array.Empty<T>()`).
* **Security First**: In cryptographic, signing, hashing, and secret-handling paths, always use constant-time comparisons (`CryptographicOperations.FixedTimeEquals`), deterministically zero sensitive buffers (`CryptographicOperations.ZeroMemory`), pin long-lived keys where feasible, and fail closed.

## Performance & Span-First Design
* **Prefer Span-Based Operations**: Default to `Span<T>`, `ReadOnlySpan<T>`, `Memory<T>`, `ReadOnlyMemory<T>`, and `IBufferWriter<T>` for parsing, formatting, hashing, serialization, and encoding paths instead of allocating intermediate strings or arrays.
* **Stack & Pooled Memory**: Use `stackalloc` for small bounded scratch buffers and pooled/rented buffers (`SpanOwner<T>`, `MemoryOwner<T>`, `BufferWriter<T>`) for larger or variable-sized data, always disposing buffer owners deterministically.
* **Zero Reflection & NativeAOT Ready**: Keep library hot paths reflection-free, trim-safe, and allocation-conscious. Avoid LINQ, boxing, and closure captures in hot execution paths.

## Beskar.Memory & Ecosystem Usage
* **Use `Beskar.Memory` for Low-Level Primitives**: Prefer `Beskar.Memory` building blocks (`BufferWriter<T>`, `ByteReader`, `ByteWriter`, `SpanOwner<T>`, `MemoryOwner<T>`, `SequenceArray<T>`, `Result<TSuccess, TError>`, `VoidResult<TError>`, endian extensions) instead of re-implementing low-level infrastructure.
* **Use `Beskar.Memory` Source Generators When Applicable**:
   * **`Beskar.Memory.Code.EnumGenerator`** (`[FastEnum]`): Use for zero-allocation enum names, validation, and parsing.
* **Isolate Internal-Only Source Generators from NuGet Consumers**:
   * Never leak build-only source generator analyzers to downstream NuGet consumers.
   * Reference internal-only generator packages with `PrivateAssets="analyzers;build;buildTransitive"` while using the real package attributes directly.

## Custom Roslyn Source Generators
* **Target `netstandard2.0` with `PolySharp` and a Dedicated `netstandard2.0` Helper Layer**:
   * All custom Roslyn incremental source generators must target `netstandard2.0` with `<LangVersion>preview</LangVersion>`, `<EnforceExtendedAnalyzerRules>true</EnforceExtendedAnalyzerRules>`, `<AllowUnsafeBlocks>true</AllowUnsafeBlocks>`, and **`PolySharp`** (`PrivateAssets="all"` and `<PolySharpUsePublicAccessibilityForGeneratedTypes>true</PolySharpUsePublicAccessibilityForGeneratedTypes>`).
   * Keep the analyzer self-contained with zero unpackaged runtime DLL dependencies.
   * Never store Roslyn `ISymbol`, `SyntaxNode`, `Compilation`, or reference-compared arrays in incremental pipeline specs; always project into immutable, value-equatable specs.
* **Clean Partial-File & Folder Splitting (Modeled on `Beskar.Memory.Code.EnumGenerator.Generator`)**:
   * `<Name>Generator.cs`, `<Name>Generator.Attributes.cs`, `<Name>Generator.Transform.cs`, `<Name>Generator.Diagnostics.cs`, `<Name>Generator.Render.cs`, `Models/`, `Rendering/`.

## Testing Guidelines
* **Framework**: Use `TUnit` on `Microsoft.Testing.Platform`.
* **Deterministic Tests**: Always keep tests 100% deterministic; use injected `TimeProvider` / fake clocks, fixed seeds, explicit synchronization signals, and isolated temp paths rather than wall-clock sleeps.
* **Test Naming without Underscores**: Test method names must **not** contain underscores (`_`). Use PascalCase.
* **Zero Comments in Tests**: Test files must not contain any inline, block, or XML comments.
