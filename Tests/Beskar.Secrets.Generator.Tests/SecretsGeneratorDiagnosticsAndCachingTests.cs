using System.Collections;
using System.Reflection;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Attributes;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Beskar.Secrets.Generator.Tests;

public sealed class SecretsGeneratorDiagnosticsAndCachingTests
{
   [Test]
   public async Task GeneratorEmitsAllExpectedDiagnosticsForInvalidDeclarations()
   {
      var source = """
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;

         namespace DiagnosticCases;

         [SecretSection("bad")]
         public sealed class NonPartialSection
         {
            [SecretProperty("a")]
            public SecretLease A { get; private set; } = null!;
         }

         [SecretSection("bad2")]
         public sealed partial class InvalidPropertiesSection
         {
            [SecretProperty("wrong-type")]
            public string RawStringSecret { get; private set; } = string.Empty;

            [SecretProperty("no-setter")]
            public SecretLease ReadOnlyLease { get; } = null!;

            [SecretProperty("   ")]
            public SecretLease EmptyNameLease { get; private set; } = null!;
         }

         public sealed class NonPartialOuter
         {
            [SecretSection("nested")]
            public sealed partial class NestedInsideNonPartial
            {
               [SecretProperty("k")]
               public SecretLease K { get; private set; } = null!;
            }
         }

         [SecretSection("dup")]
         public sealed partial class DuplicatePathSection
         {
            [SecretProperty("same")]
            public SecretLease First { get; private set; } = null!;

            [SecretProperty("same")]
            public SecretLease Second { get; private set; } = null!;
         }

         [SecretSection("generic")]
         public sealed partial class GenericSection<T>
         {
            [SecretProperty("k")]
            public SecretLease K { get; private set; } = null!;
         }
         """;

      var compilation = CreateCompilation([CSharpSyntaxTree.ParseText(source)]);
      var driver = CSharpGeneratorDriver.Create(new SecretsGenerator());
      var runResult = driver.RunGenerators(compilation).GetRunResult();
      var ids = runResult.Diagnostics.Select(static d => d.Id).ToHashSet(StringComparer.Ordinal);

      await Assert.That(ids.Contains("BSKSEC001")).IsTrue();
      await Assert.That(ids.Contains("BSKSEC002")).IsTrue();
      await Assert.That(ids.Contains("BSKSEC003")).IsTrue();
      await Assert.That(ids.Contains("BSKSEC004")).IsTrue();
      await Assert.That(ids.Contains("BSKSEC005")).IsTrue();
      await Assert.That(ids.Contains("BSKSEC006")).IsTrue();
      await Assert.That(ids.Contains("BSKSEC007")).IsTrue();
   }

   [Test]
   public async Task EmptySectionCompilesWithZeroWarningsAndZeroErrors()
   {
      var source = """
         using Beskar.Secrets.Contracts.Attributes;

         namespace CleanCases;

         [SecretSection("empty")]
         public sealed partial class EmptySection
         {
         }
         """;

      var compilation = CreateCompilation([CSharpSyntaxTree.ParseText(source)]);
      var driver = CSharpGeneratorDriver.Create(new SecretsGenerator());
      driver.RunGeneratorsAndUpdateCompilation(compilation, out var updatedCompilation, out var genDiagnostics);

      var compileDiagnostics = updatedCompilation.GetDiagnostics()
         .Where(static d => d.Severity >= DiagnosticSeverity.Warning)
         .ToList();

      await Assert.That(genDiagnostics.Length).IsEqualTo(0);
      await Assert.That(compileDiagnostics.Count).IsEqualTo(0);
   }

   [Test]
   public async Task IncrementalPipelineCachesOutputsRejectsUnrelatedTypesAndContainsNoForbiddenRoslynTypes()
   {
      var sectionSource = """
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;

         namespace CachedDemo;

         [SecretSection("billing")]
         public sealed partial class BillingSecrets
         {
            [SecretProperty("api-key")]
            public SecretLease ApiKey { get; private set; } = null!;
         }
         """;

      var tree1 = CSharpSyntaxTree.ParseText(sectionSource);
      var unrelated1 = CSharpSyntaxTree.ParseText("namespace Other { public static class Helper { public static int X => 1; } }");
      var unrelated2 = CSharpSyntaxTree.ParseText("namespace Other { [System.Obsolete] public sealed class Unrelated { public int Y => 2; } }");

      var compilation1 = CreateCompilation([tree1, unrelated1]);
      var generator = new SecretsGenerator();

      GeneratorDriver driver = CSharpGeneratorDriver.Create(
         [generator.AsSourceGenerator()],
         driverOptions: new GeneratorDriverOptions(default, trackIncrementalGeneratorSteps: true));

      driver = driver.RunGenerators(compilation1);
      var compilation2 = compilation1.ReplaceSyntaxTree(unrelated1, unrelated2);
      driver = driver.RunGenerators(compilation2);

      var runResult = driver.GetRunResult().Results[0];
      var outputSteps = runResult.TrackedOutputSteps.SelectMany(static kv => kv.Value).ToList();

      await Assert.That(outputSteps.Count).IsGreaterThan(0);
      await Assert.That(outputSteps.All(static s => s.Outputs.All(static o => o.Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged))).IsTrue();

      var trackedSectionSteps = runResult.TrackedSteps["SecretSections"];
      var sectionStepOutputs = trackedSectionSteps
         .SelectMany(static s => s.Outputs)
         .ToList();

      await Assert.That(sectionStepOutputs.Count).IsEqualTo(1);
      await Assert.That(sectionStepOutputs[0].Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged).IsTrue();

      var visited = new HashSet<object>(ReferenceEqualityComparer.Instance);
      AssertNoForbiddenPipelineObjects(sectionStepOutputs[0].Value, visited);
   }

   private static void AssertNoForbiddenPipelineObjects(object? value, HashSet<object> visited)
   {
      if (value is null)
      {
         return;
      }

      var type = value.GetType();

      if (type.IsPrimitive || type == typeof(string) || type.IsEnum)
      {
         return;
      }

      if (value is ISymbol or SyntaxNode or SemanticModel or Location or Compilation)
      {
         throw new InvalidOperationException($"Forbidden Roslyn object '{type.FullName}' found in incremental generator pipeline.");
      }

      if (type.IsArray || (value is IList && !IsValueEquatableSequence(type)) || value is IDictionary)
      {
         throw new InvalidOperationException($"Forbidden reference-compared collection '{type.FullName}' found in incremental generator pipeline.");
      }

      if (!type.IsValueType && !visited.Add(value))
      {
         return;
      }

      if (IsValueEquatableSequence(type))
      {
         foreach (var element in (IEnumerable)value)
         {
            AssertNoForbiddenPipelineObjects(element, visited);
         }

         return;
      }

      var fields = type.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);

      for (var i = 0; i < fields.Length; i++)
      {
         AssertNoForbiddenPipelineObjects(fields[i].GetValue(value), visited);
      }
   }

   private static bool IsValueEquatableSequence(Type type)
      => type.IsGenericType && type.Name.StartsWith("SequenceArray`", StringComparison.Ordinal);

   private static CSharpCompilation CreateCompilation(IEnumerable<SyntaxTree> trees)
   {
      var runtimeDir = Path.GetDirectoryName(typeof(object).Assembly.Location)!;
      var references = new List<MetadataReference>
      {
         MetadataReference.CreateFromFile(typeof(object).Assembly.Location),
         MetadataReference.CreateFromFile(typeof(SecretSectionAttribute).Assembly.Location),
         MetadataReference.CreateFromFile(typeof(Result<int, int>).Assembly.Location),
         MetadataReference.CreateFromFile(typeof(Enumerable).Assembly.Location)
      };

      string[] runtimeAssemblies =
      [
         "System.Runtime.dll",
         "System.Collections.dll",
         "System.Threading.Tasks.dll",
         "netstandard.dll"
      ];

      for (var i = 0; i < runtimeAssemblies.Length; i++)
      {
         var path = Path.Combine(runtimeDir, runtimeAssemblies[i]);

         if (File.Exists(path))
         {
            references.Add(MetadataReference.CreateFromFile(path));
         }
      }

      return CSharpCompilation.Create(
         "SecretsGeneratorTestAssembly",
         trees,
         references,
         new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Enable));
   }
}
