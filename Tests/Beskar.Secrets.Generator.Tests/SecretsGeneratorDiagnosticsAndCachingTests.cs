using System.Collections;
using System.Reflection;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Attributes;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Generator.Tests;

public sealed class SecretsGeneratorDiagnosticsAndCachingTests
{
   [Test]
   [Arguments("BSKSEC001", "public sealed class Bad { [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC001", "internal class Bad { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; }")]
   [Arguments("BSKSEC002", "public sealed partial class Bad { [SecretProperty(\"a\")] public string A { get; private set; } = \"\"; }")]
   [Arguments("BSKSEC002", "public sealed partial class Bad { [SecretProperty(\"a\")] public byte[] A { get; private set; } = []; }")]
   [Arguments("BSKSEC002", "public sealed partial class Bad { [SecretProperty(\"a\")] public int A { get; set; } }")]
   [Arguments("BSKSEC002", "public sealed partial class Bad { [SecretProperty(\"a\")] public ReadOnlyMemory<byte> A { get; set; } }")]
   [Arguments("BSKSEC002", "public sealed partial class Bad { [SecretProperty(\"a\")] public PinnedSecretBuffer A { get; set; } = null!; }")]
   [Arguments("BSKSEC002", "public sealed partial class Bad { [SecretProperty(\"a\")] public object? A { get; set; } }")]
   [Arguments("BSKSEC003", "public sealed partial class Bad { [SecretProperty(\"a\")] public SecretLease A { get; } = null!; }")]
   [Arguments("BSKSEC003", "public sealed partial class Bad { [SecretProperty(\"a\")] public static SecretLease A { get; set; } = null!; }")]
   [Arguments("BSKSEC004", "public sealed partial class Bad { [SecretProperty(\"\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC004", "public sealed partial class Bad { [SecretProperty(\"   \")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC004", "public sealed partial class Bad { [SecretProperty(\"/\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC004", "public sealed partial class Bad { [SecretProperty(\"///\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC006", "public sealed partial class Bad { [SecretProperty(\"same\")] public SecretLease A { get; set; } = null!; [SecretProperty(\"same\")] public SecretLease B { get; set; } = null!; }")]
   [Arguments("BSKSEC006", "public sealed partial class Bad { [SecretProperty(\"same\")] public SecretLease A { get; set; } = null!; [SecretProperty(\"/same/\")] public SecretLease B { get; set; } = null!; }")]
   [Arguments("BSKSEC006", "public sealed partial class Bad { [SecretProperty(\"same\")] public SecretLease A { get; set; } = null!; [SecretProperty(\" same \")] public SecretLease B { get; set; } = null!; }")]
   [Arguments("BSKSEC007", "public partial struct Bad { [SecretProperty(\"a\")] public SecretLease A { get; set; } }")]
   [Arguments("BSKSEC007", "public partial record struct Bad { [SecretProperty(\"a\")] public SecretLease A { get; set; } }")]
   [Arguments("BSKSEC007", "public partial record Bad { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; }")]
   [Arguments("BSKSEC007", "public static partial class Bad { }")]
   [Arguments("BSKSEC007", "public abstract partial class Bad { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; }")]
   [Arguments("BSKSEC007", "public sealed partial class Bad<T> { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; }")]
   [Arguments("BSKSEC007", "public sealed partial class Bad<T1, T2> { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; }")]
   [Arguments("BSKSEC007", "public sealed partial class Bad { public Bad(int requiredArg) { _ = requiredArg; } [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; }")]
   public async Task GeneratorEmitsExactDiagnosticIdAndSuppressesCodeGenerationForInvalidSection(
      string expectedDiagnosticId,
      string typeDeclaration)
   {
      var source = $$"""
         using System;
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;

         namespace InvalidCases;

         [SecretSection("pfx")]
         {{typeDeclaration}}
         """;

      var compilation = CreateCompilation([CSharpSyntaxTree.ParseText(source)]);
      var driver = CSharpGeneratorDriver.Create(new SecretsGenerator());
      var runResult = driver.RunGenerators(compilation).GetRunResult();

      await Assert.That(runResult.Diagnostics.Any(d => d.Id == expectedDiagnosticId && d.Severity == DiagnosticSeverity.Error)).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   [Arguments("public sealed class Outer { [SecretSection(\"n\")] public sealed partial class Inner { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } }")]
   [Arguments("public struct Outer { [SecretSection(\"n\")] public sealed partial class Inner { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } }")]
   [Arguments("public record Outer { [SecretSection(\"n\")] public sealed partial class Inner { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } }")]
   [Arguments("public class GrandParent { public partial class Parent { [SecretSection(\"n\")] public sealed partial class Inner { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } } }")]
   public async Task GeneratorEmitsBskSec005WhenAnyEnclosingTypeIsNotPartial(string nestedDeclaration)
   {
      var source = $$"""
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;

         namespace NestedInvalidCases;

         {{nestedDeclaration}}
         """;

      var compilation = CreateCompilation([CSharpSyntaxTree.ParseText(source)]);
      var driver = CSharpGeneratorDriver.Create(new SecretsGenerator());
      var runResult = driver.RunGenerators(compilation).GetRunResult();

      await Assert.That(runResult.Diagnostics.Any(d => d.Id == "BSKSEC005" && d.Severity == DiagnosticSeverity.Error)).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   [Arguments("fileScopedPublic", "namespace Ns.A; [SecretSection(\"billing\")] public sealed partial class S { [SecretProperty(\"k\")] public SecretLease K { get; private set; } = null!; }")]
   [Arguments("blockScopedInternal", "namespace Ns.B { [SecretSection(\"billing\")] internal sealed partial class S { [SecretProperty(\"k\")] public SecretLease K { get; init; } = null!; } }")]
   [Arguments("globalNamespace", "[SecretSection(\"billing\")] public sealed partial class GlobalSecrets { [SecretProperty(\"k\")] public SecretLease K { get; set; } = null!; }")]
   [Arguments("unsealedPublic", "namespace Ns.C; [SecretSection(\"billing\")] public partial class S { [SecretProperty(\"k\")] public SecretLease K { get; set; } = null!; }")]
   [Arguments("emptySection", "namespace Ns.D; [SecretSection(\"empty\")] public sealed partial class S { }")]
   [Arguments("noPrefix", "namespace Ns.E; [SecretSection] public sealed partial class S { [SecretProperty(\"root/key\")] public SecretLease K { get; set; } = null!; }")]
   [Arguments("slashTrimmedPrefix", "namespace Ns.F; [SecretSection(\"/a/b/\")] public sealed partial class S { [SecretProperty(\"/c/d/\")] public SecretLease K { get; set; } = null!; }")]
   [Arguments("optionalNullable", "namespace Ns.G; [SecretSection(\"opt\")] public sealed partial class S { [SecretProperty(\"a\", Required = false)] public SecretLease? A { get; private set; } }")]
   [Arguments("mixedRequiredOptional", "namespace Ns.H; [SecretSection(\"mix\")] public sealed partial class S { [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; [SecretProperty(\"b\", Required = false)] public SecretLease? B { get; private set; } public int Helper => 42; }")]
   [Arguments("optionalCtorParams", "namespace Ns.I; [SecretSection(\"ctor\")] public sealed partial class S { public S(int x = 1) { _ = x; } [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; }")]
   [Arguments("nestedInStaticClass", "namespace Ns.J; public static partial class Host { [SecretSection(\"s\")] public sealed partial class S { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } }")]
   [Arguments("nestedInAbstractClass", "namespace Ns.K; public abstract partial class Host { [SecretSection(\"s\")] public sealed partial class S { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } }")]
   [Arguments("nestedInStruct", "namespace Ns.L; public partial struct Host { [SecretSection(\"s\")] public sealed partial class S { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } }")]
   [Arguments("nestedInRecord", "namespace Ns.M; public partial record Host { [SecretSection(\"s\")] public sealed partial class S { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } }")]
   [Arguments("nestedInRecordStruct", "namespace Ns.N; public partial record struct Host { [SecretSection(\"s\")] public sealed partial class S { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } }")]
   [Arguments("nestedInGenericHost", "namespace Ns.O; public partial class Host<T1, T2> { [SecretSection(\"s\")] public sealed partial class S { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } }")]
   [Arguments("deepThreeLevelNesting", "namespace Ns.P; public partial class L1 { internal partial class L2<T> { public sealed partial class L3 { [SecretSection(\"s\")] public sealed partial class S { [SecretProperty(\"a\")] public SecretLease A { get; set; } = null!; } } } }")]
   [Arguments("escapedQuotesAndBackslash", "namespace Ns.Q; [SecretSection(\"p\")] public sealed partial class S { [SecretProperty(\"a\\\\b\\\"c\")] public SecretLease A { get; set; } = null!; }")]
   [Arguments("escapedControlChars", "namespace Ns.R; [SecretSection(\"p\")] public sealed partial class S { [SecretProperty(\"line1\\t\\r\\n\\0\\u0085\\u2028\\u2029\")] public SecretLease A { get; set; } = null!; }")]
   [Arguments("unicodeSecretPath", "namespace Ns.S; [SecretSection(\"日本語\")] public sealed partial class S { [SecretProperty(\"ключ-🔐\")] public SecretLease A { get; set; } = null!; }")]
   [Arguments("internalSetter", "namespace Ns.T; [SecretSection(\"p\")] public sealed partial class S { [SecretProperty(\"a\")] public SecretLease A { get; internal set; } = null!; }")]
   public async Task ValidSectionDeclarationsCompileWithZeroWarningsAndZeroErrors(string caseName, string declaration)
   {
      var source = $$"""
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;

         {{declaration}}
         """;

      var compilation = CreateCompilation([CSharpSyntaxTree.ParseText(source)]);
      var driver = CSharpGeneratorDriver.Create(new SecretsGenerator());
      driver.RunGeneratorsAndUpdateCompilation(compilation, out var updatedCompilation, out var genDiagnostics);

      var compileDiagnostics = updatedCompilation.GetDiagnostics()
         .Where(static d => d.Severity >= DiagnosticSeverity.Warning)
         .ToList();

      await Assert.That(caseName.Length).IsGreaterThan(0);
      await Assert.That(genDiagnostics.Length).IsEqualTo(0);
      await Assert.That(compileDiagnostics.Count).IsEqualTo(0);
   }

   [Test]
   [MatrixDataSource]
   public async Task PrefixAndPropertyPathNormalizationEmitsExactSecretPathLiteral(
      [Matrix("", "prod", "/prod/", "  /prod/api/  ")] string prefix,
      [Matrix("key", "/key/", "db/pass", " /db/pass/ ")] string propertyName)
   {
      var expectedPrefix = prefix.Trim().Trim('/');
      var expectedName = propertyName.Trim().Trim('/');
      var expectedFull = string.IsNullOrEmpty(expectedPrefix) ? expectedName : $"{expectedPrefix}/{expectedName}";

      var source = $$"""
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;

         namespace PathMatrix;

         [SecretSection("{{prefix}}")]
         public sealed partial class NormalizedSection
         {
            [SecretProperty("{{propertyName}}")]
            public SecretLease Value { get; private set; } = null!;
         }
         """;

      var compilation = CreateCompilation([CSharpSyntaxTree.ParseText(source)]);
      var driver = CSharpGeneratorDriver.Create(new SecretsGenerator());
      driver.RunGeneratorsAndUpdateCompilation(compilation, out var updatedCompilation, out var genDiagnostics);
      var generated = driver.RunGenerators(compilation).GetRunResult().Results[0].GeneratedSources[0].SourceText.ToString();

      await Assert.That(genDiagnostics.Length).IsEqualTo(0);
      await Assert.That(updatedCompilation.GetDiagnostics().Where(static d => d.Severity >= DiagnosticSeverity.Warning).Count()).IsEqualTo(0);
      await Assert.That(generated.Contains($"\"{expectedFull}\"", StringComparison.Ordinal)).IsTrue();
   }

   [Test]
   [Arguments("editUnrelatedFile")]
   [Arguments("addUnrelatedAttributedType")]
   [Arguments("editCommentsInSectionFile")]
   [Arguments("editHelperMethodInsideSection")]
   public async Task IncrementalPipelinePreservesCachedOutputsAcrossNonSemanticEdits(string editScenario)
   {
      var sectionSource1 = """
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;

         namespace CachedDemo;

         [SecretSection("billing")]
         public sealed partial class BillingSecrets
         {
            [SecretProperty("api-key")]
            public SecretLease ApiKey { get; private set; } = null!;

            public int Compute() => 1;
         }
         """;

      var sectionSource2 = editScenario switch
      {
         "editCommentsInSectionFile" => sectionSource1 + "\n// trailing comment\n",
         "editHelperMethodInsideSection" => sectionSource1.Replace("=> 1;", "=> 999;", StringComparison.Ordinal),
         _ => sectionSource1
      };

      var unrelated1 = "namespace Other { public static class Helper { public static int X => 1; } }";
      var unrelated2 = editScenario switch
      {
         "editUnrelatedFile" => "namespace Other { public static class Helper { public static int X => 2; } }",
         "addUnrelatedAttributedType" => "namespace Other { [System.Obsolete] public sealed class Ignored { public int Y => 3; } }",
         _ => unrelated1
      };

      var treeSection1 = CSharpSyntaxTree.ParseText(sectionSource1, path: "BillingSecrets.cs");
      var treeSection2 = CSharpSyntaxTree.ParseText(sectionSource2, path: "BillingSecrets.cs");
      var treeOther1 = CSharpSyntaxTree.ParseText(unrelated1, path: "Other.cs");
      var treeOther2 = CSharpSyntaxTree.ParseText(unrelated2, path: "Other.cs");

      var compilation1 = CreateCompilation([treeSection1, treeOther1]);
      var generator = new SecretsGenerator();

      GeneratorDriver driver = CSharpGeneratorDriver.Create(
         [generator.AsSourceGenerator()],
         driverOptions: new GeneratorDriverOptions(default, trackIncrementalGeneratorSteps: true));

      driver = driver.RunGenerators(compilation1);

      var compilation2 = compilation1
         .ReplaceSyntaxTree(treeSection1, treeSection2)
         .ReplaceSyntaxTree(treeOther1, treeOther2);

      driver = driver.RunGenerators(compilation2);

      var runResult = driver.GetRunResult().Results[0];
      var outputSteps = runResult.TrackedOutputSteps.SelectMany(static kv => kv.Value).ToList();

      await Assert.That(outputSteps.Count).IsGreaterThan(0);
      await Assert.That(outputSteps.All(static s => s.Outputs.All(static o => o.Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged))).IsTrue();

      var sectionOutputs = runResult.TrackedSteps["SecretSections"]
         .SelectMany(static s => s.Outputs)
         .ToList();

      await Assert.That(sectionOutputs.Count).IsEqualTo(1);
      await Assert.That(sectionOutputs[0].Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged).IsTrue();

      var visited = new HashSet<object>(ReferenceEqualityComparer.Instance);
      AssertNoForbiddenPipelineObjects(sectionOutputs[0].Value, visited);
   }

   [Test]
   public async Task EditingOneSectionLeavesSiblingSectionCachedAndEmitsDeterministicOutputRegardlessOfFileOrder()
   {
      var secA1 = """
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;
         namespace Multi;
         [SecretSection("a")]
         public sealed partial class SectionA
         {
            [SecretProperty("k1")]
            public SecretLease K1 { get; private set; } = null!;
         }
         """;

      var secA2 = secA1.Replace("\"k1\"", "\"k1-rotated\"", StringComparison.Ordinal);

      var secB = """
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;
         namespace Multi;
         public partial class Outer<T>
         {
            [SecretSection("b")]
            public sealed partial class SectionB
            {
               [SecretProperty("k2")]
               public SecretLease K2 { get; private set; } = null!;
            }
         }
         """;

      var treeA1 = CSharpSyntaxTree.ParseText(secA1, path: "A.cs");
      var treeA2 = CSharpSyntaxTree.ParseText(secA2, path: "A.cs");
      var treeB = CSharpSyntaxTree.ParseText(secB, path: "B.cs");

      var comp1 = CreateCompilation([treeA1, treeB]);
      var generator = new SecretsGenerator();

      GeneratorDriver driver = CSharpGeneratorDriver.Create(
         [generator.AsSourceGenerator()],
         driverOptions: new GeneratorDriverOptions(default, trackIncrementalGeneratorSteps: true));

      driver = driver.RunGenerators(comp1);
      var comp2 = comp1.ReplaceSyntaxTree(treeA1, treeA2);
      driver = driver.RunGenerators(comp2);

      var runResult = driver.GetRunResult().Results[0];
      var outputs = runResult.TrackedSteps["SecretSections"].SelectMany(static s => s.Outputs).ToList();

      await Assert.That(outputs.Count).IsEqualTo(2);
      await Assert.That(outputs.Count(static o => o.Reason == IncrementalStepRunReason.Modified)).IsEqualTo(1);
      await Assert.That(outputs.Count(static o => o.Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged)).IsEqualTo(1);

      var visited = new HashSet<object>(ReferenceEqualityComparer.Instance);

      foreach (var item in outputs)
      {
         AssertNoForbiddenPipelineObjects(item.Value, visited);
      }

      var forward = CSharpGeneratorDriver.Create(new SecretsGenerator()).RunGenerators(CreateCompilation([treeA2, treeB])).GetRunResult();
      var reverse = CSharpGeneratorDriver.Create(new SecretsGenerator()).RunGenerators(CreateCompilation([treeB, treeA2])).GetRunResult();

      var forwardMap = forward.Results[0].GeneratedSources.ToDictionary(static s => s.HintName, static s => s.SourceText.ToString(), StringComparer.Ordinal);
      var reverseMap = reverse.Results[0].GeneratedSources.ToDictionary(static s => s.HintName, static s => s.SourceText.ToString(), StringComparer.Ordinal);

      await Assert.That(forwardMap.Count).IsEqualTo(2);
      await Assert.That(reverseMap.Count).IsEqualTo(2);

      foreach (var pair in forwardMap)
      {
         await Assert.That(reverseMap[pair.Key]).IsEqualTo(pair.Value);
      }
   }

   [Test]
   public async Task GeneratorCompilesWithCompetingLocalTypeNamesAndEscapedKeywordIdentifiers()
   {
      var source = """
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;

         namespace @namespace.@event;

         public sealed class Result<T1, T2>
         {
            public Result(int unused)
            {
               _ = unused;
            }
         }

         public sealed class Dictionary<TKey, TValue>
         {
            public Dictionary(int unused)
            {
               _ = unused;
            }
         }

         public partial class @class<@in>
         {
            [SecretSection("billing")]
            public sealed partial class @event
            {
               [SecretProperty("primary")]
               public SecretLease @default { get; private set; } = null!;

               [SecretProperty("secondary", Required = false)]
               public SecretLease? @params { get; private set; }
            }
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
   [Arguments("BSKSEC008", "namespace InvalidEdge; [SecretSection(\"opt\")] public sealed partial class OptionalNonNull { [SecretProperty(\"a\", Required = false)] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC009", "namespace InvalidEdge; [SecretSection(\"file\")] file sealed partial class FileScopedSecrets { [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC009", "namespace InvalidEdge; file partial class FileOuter { [SecretSection(\"file\")] public sealed partial class Inner { [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; } }")]
   [Arguments("BSKSEC010", "namespace InvalidEdge; [SecretSection(\"p\")] public sealed partial class DoubleSlashProp { [SecretProperty(\"a//b\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC010", "namespace InvalidEdge; [SecretSection(\"p\")] public sealed partial class WhitespaceSegProp { [SecretProperty(\"a/   /b\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC010", "namespace InvalidEdge; [SecretSection(\"p//q\")] public sealed partial class DoubleSlashPrefix { [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC011", "namespace InvalidEdge; [SecretSection(\"p\")] public sealed partial class RequiredNonSecretProp { public required string Env { get; init; } [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC011", "namespace InvalidEdge; [SecretSection(\"p\")] public sealed partial class RequiredNonSecretField { public required string Env; [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC012", "namespace InvalidEdge; [SecretSection(\"p\")] public sealed partial class CustomToString { public override string ToString() => \"x\"; [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC012", "namespace InvalidEdge; [SecretSection(\"p\")] public sealed partial class CustomDispose { public void Dispose() { } [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC012", "namespace InvalidEdge; [SecretSection(\"p\")] public sealed partial class CustomIsDisposed { public bool IsDisposed => false; [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC012", "namespace InvalidEdge; [SecretSection(\"p\")] public sealed partial class CustomSecretPaths { public static int SecretPaths => 0; [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC012", "namespace InvalidEdge; public class SealedToStringBase { public sealed override string ToString() => \"base\"; } [SecretSection(\"p\")] public sealed partial class DerivedFromSealedToString : SealedToStringBase { [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   [Arguments("BSKSEC007", "namespace InvalidEdge; [SecretSection(\"p\")] public sealed partial class AmbiguousOptionalCtors { public AmbiguousOptionalCtors(int a = 1) { _ = a; } public AmbiguousOptionalCtors(string b = \"\") { _ = b; } [SecretProperty(\"a\")] public SecretLease A { get; private set; } = null!; }")]
   public async Task GeneratorEmitsDiagnosticsForFileLocalSectionAndNonNullableOptionalProperty(
      string expectedDiagnosticId,
      string declaration)
   {
      var source = $$"""
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;

         {{declaration}}
         """;

      var compilation = CreateCompilation([CSharpSyntaxTree.ParseText(source)]);
      var driver = CSharpGeneratorDriver.Create(new SecretsGenerator());
      var runResult = driver.RunGenerators(compilation).GetRunResult();

      await Assert.That(runResult.Diagnostics.Any(d => d.Id == expectedDiagnosticId && d.Severity == DiagnosticSeverity.Error)).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   public async Task GenericAndUnderscoreEnclosingTypesNeverCollideOnHintNamesAndTrimWhitespaceInsideSlashes()
   {
      var source = """
         using System.Diagnostics.CodeAnalysis;
         using Beskar.Secrets.Contracts.Attributes;
         using Beskar.Secrets.Contracts.Primitives;

         namespace CollisionCheck;

         public partial class Outer_1
         {
            [SecretSection("/ payments /")]
            public sealed partial class Section
            {
               [SecretProperty("/ stripe /")]
               public SecretLease Stripe { get; private set; } = null!;
            }
         }

         public partial class Outer<T>
         {
            [SecretSection("orders")]
            public sealed partial class Section
            {
               public string Tag { get; init; }

               [SetsRequiredMembers]
               public Section()
               {
                  Tag = "ok";
                  RequiredInitializedByCtor = "ok";
               }

               public Section(int extra = 0)
               {
                  Tag = extra.ToString();
                  RequiredInitializedByCtor = "ok";
               }

               public required string RequiredInitializedByCtor { get; init; }

               [SecretProperty("signing")]
               public SecretLease Signing { get; private set; } = null!;
            }
         }
         """;

      var tree1 = CSharpSyntaxTree.ParseText(source, path: "Collisions.cs");
      var tree2 = CSharpSyntaxTree.ParseText(source + "\n", path: "Collisions.cs");
      var compilation1 = CreateCompilation([tree1]);
      var generator = new SecretsGenerator();

      GeneratorDriver driver = CSharpGeneratorDriver.Create(
         [generator.AsSourceGenerator()],
         driverOptions: new GeneratorDriverOptions(default, trackIncrementalGeneratorSteps: true));

      driver = driver.RunGeneratorsAndUpdateCompilation(compilation1, out var updatedCompilation, out var genDiagnostics);
      var compileDiagnostics = updatedCompilation.GetDiagnostics().Where(static d => d.Severity >= DiagnosticSeverity.Warning).ToList();

      await Assert.That(genDiagnostics.Length).IsEqualTo(0);
      await Assert.That(compileDiagnostics.Count).IsEqualTo(0);

      var run1 = driver.GetRunResult().Results[0];
      await Assert.That(run1.GeneratedSources.Length).IsEqualTo(2);
      await Assert.That(run1.GeneratedSources[0].HintName).IsNotEqualTo(run1.GeneratedSources[1].HintName);

      var outer1Source = run1.GeneratedSources.Single(static s => s.HintName.Contains("Outer_1", StringComparison.Ordinal)).SourceText.ToString();
      await Assert.That(outer1Source.Contains("\"payments/stripe\"", StringComparison.Ordinal)).IsTrue();

      var compilation2 = compilation1.ReplaceSyntaxTree(tree1, tree2);
      driver = driver.RunGenerators(compilation2);
      var run2 = driver.GetRunResult().Results[0];
      var cachedSteps = run2.TrackedSteps["SecretSections"].SelectMany(static s => s.Outputs).ToList();
      await Assert.That(cachedSteps.Count).IsEqualTo(2);
      await Assert.That(cachedSteps.All(static o => o.Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged)).IsTrue();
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
