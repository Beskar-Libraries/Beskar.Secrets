using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Contracts.Tests;

public sealed class SecretPolicyRuleTests
{
   [Test]
   [Arguments("payments/stripe", "payments/stripe", true)]
   [Arguments("/payments/stripe/", "payments/stripe", true)]
   [Arguments("payments/stripe", "/payments/stripe/", true)]
   [Arguments("payments/stripe", "payments/Stripe", false)]
   [Arguments("payments/stripe", "payments/stripe2", false)]
   [Arguments("payments/stripe", "payments/stripe/sub", false)]
   [Arguments("payments/stripe", "payments", false)]
   [Arguments("payments/*", "payments/stripe", true)]
   [Arguments("payments/*", "payments/paypal", true)]
   [Arguments("payments/*", "payments/stripe/live", false)]
   [Arguments("payments/*", "payments", false)]
   [Arguments("payments/*", "payments/", false)]
   [Arguments("payments/*", "payments2/stripe", false)]
   [Arguments("payments/**", "payments", true)]
   [Arguments("payments/**", "payments/stripe", true)]
   [Arguments("payments/**", "payments/stripe/live/v2", true)]
   [Arguments("payments/**", "payments2/stripe", false)]
   [Arguments("payments/**", "other/payments/stripe", false)]
   [Arguments("*", "stripe", true)]
   [Arguments("*", "payments/stripe", false)]
   [Arguments("**", "stripe", true)]
   [Arguments("**", "payments/stripe/live/v2", true)]
   [Arguments("/**", "payments/stripe", true)]
   [Arguments("payments/stripe", "", false)]
   [Arguments("payments/stripe", "/", false)]
   [Arguments("payments/stripe", "///", false)]
   [Arguments("**", "", false)]
   [Arguments("**", "///", false)]
   [Arguments("a/b/c/*", "a/b/c/d", true)]
   [Arguments("a/b/c/*", "a/b/c/d/e", false)]
   [Arguments("a/b/c/**", "a/b/c", true)]
   [Arguments("a/b/c/**", "a/b/c/d/e/f", true)]
   [Arguments("a/b/c/**", "a/b/cd", false)]
   [Arguments("payments/a?b", "payments/a?b", true)]
   [Arguments("payments/a?b", "payments/axb", false)]
   public async Task GlobPatternsMatchExactSingleSegmentAndSubtreeRulesPrecisely(string pattern, string path, bool expected)
   {
      var rule = SecretPolicyRule.Allow(pattern, SecretPermission.Read);

      await Assert.That(rule.MatchesPath(path)).IsEqualTo(expected);
   }

   [Test]
   [Arguments("")]
   [Arguments("   ")]
   public async Task PolicyRuleFactoriesRejectEmptyOrWhitespacePatterns(string invalidPattern)
   {
      await Assert.That(() => SecretPolicyRule.Allow(invalidPattern, SecretPermission.Read)).Throws<ArgumentException>();
      await Assert.That(() => SecretPolicyRule.Deny(invalidPattern, SecretPermission.Read)).Throws<ArgumentException>();
   }

   [Test]
   public async Task DefaultRuleStructMatchesNothing()
   {
      SecretPolicyRule emptyRule = default;

      await Assert.That(emptyRule.MatchesPath("payments/stripe")).IsFalse();
      await Assert.That(emptyRule.MatchesPath("any")).IsFalse();
   }

   [Test]
   public async Task PolicyConstructorRejectsInvalidPrincipalsAndMalformedRules()
   {
      await Assert.That(() => new SecretAccessPolicy("", [])).Throws<ArgumentException>();
      await Assert.That(() => new SecretAccessPolicy("   ", [])).Throws<ArgumentException>();
      await Assert.That(() => new SecretAccessPolicy("svc", null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new SecretAccessPolicy("svc", [new SecretPolicyRule((SecretPolicyEffect)99, "a/*", SecretPermission.Read)])).Throws<ArgumentException>();
      await Assert.That(() => new SecretAccessPolicy("svc", [new SecretPolicyRule(SecretPolicyEffect.Allow, " ", SecretPermission.Read)])).Throws<ArgumentException>();
   }

   [Test]
   [Arguments(SecretPermission.Read)]
   [Arguments(SecretPermission.Write)]
   [Arguments(SecretPermission.Delete)]
   [Arguments(SecretPermission.Undelete)]
   [Arguments(SecretPermission.Destroy)]
   [Arguments(SecretPermission.List)]
   [Arguments(SecretPermission.ReadMetadata)]
   [Arguments(SecretPermission.All)]
   public async Task EmptyPolicyDeniesEveryPermissionByDefault(SecretPermission permission)
   {
      var policy = new SecretAccessPolicy("nobody", []);

      await Assert.That(policy.PrincipalName).IsEqualTo("nobody");
      await Assert.That(policy.Rules.Count).IsEqualTo(0);
      await Assert.That(policy.IsAllowed("payments/stripe", permission)).IsFalse();
   }

   [Test]
   [Arguments(SecretPermission.Read)]
   [Arguments(SecretPermission.Write)]
   [Arguments(SecretPermission.Delete)]
   [Arguments(SecretPermission.Undelete)]
   [Arguments(SecretPermission.Destroy)]
   [Arguments(SecretPermission.List)]
   [Arguments(SecretPermission.ReadMetadata)]
   public async Task ExplicitSinglePermissionDenyBlocksCompositePermissionQueryRegardlessOfRuleOrder(SecretPermission deniedPermission)
   {
      var allowFirst = new SecretAccessPolicy(
         "svc-allow-first",
         [
            SecretPolicyRule.Allow("payments/**", SecretPermission.All),
            SecretPolicyRule.Deny("payments/root/**", deniedPermission)
         ]);

      var denyFirst = new SecretAccessPolicy(
         "svc-deny-first",
         [
            SecretPolicyRule.Deny("payments/root/**", deniedPermission),
            SecretPolicyRule.Allow("payments/**", SecretPermission.All)
         ]);

      await Assert.That(allowFirst.IsAllowed("payments/root/master", deniedPermission)).IsFalse();
      await Assert.That(allowFirst.IsAllowed("payments/root/master", SecretPermission.All)).IsFalse();
      await Assert.That(denyFirst.IsAllowed("payments/root/master", deniedPermission)).IsFalse();
      await Assert.That(denyFirst.IsAllowed("payments/root/master", SecretPermission.All)).IsFalse();

      var remaining = SecretPermission.All & ~deniedPermission;
      await Assert.That(allowFirst.IsAllowed("payments/root/master", remaining)).IsTrue();
      await Assert.That(denyFirst.IsAllowed("payments/root/master", remaining)).IsTrue();
      await Assert.That(allowFirst.IsAllowed("payments/public/key", SecretPermission.All)).IsTrue();
   }

   [Test]
   public async Task MultipleSeparateAllowRulesComposeForCompositePermissionRequests()
   {
      var policy = new SecretAccessPolicy(
         "composed-service",
         [
            SecretPolicyRule.Allow("app/**", SecretPermission.Read),
            SecretPolicyRule.Allow("app/config/*", SecretPermission.Write),
            SecretPolicyRule.Deny("app/config/locked", SecretPermission.Write)
         ]);

      await Assert.That(policy.IsAllowed("app/config/db", SecretPermission.Read | SecretPermission.Write)).IsTrue();
      await Assert.That(policy.IsAllowed("app/config/db", SecretPermission.Read | SecretPermission.Delete)).IsFalse();
      await Assert.That(policy.IsAllowed("app/config/locked", SecretPermission.Read)).IsTrue();
      await Assert.That(policy.IsAllowed("app/config/locked", SecretPermission.Write)).IsFalse();
      await Assert.That(policy.IsAllowed("app/config/locked", SecretPermission.Read | SecretPermission.Write)).IsFalse();
      await Assert.That(policy.IsAllowed("app/config/db", SecretPermission.None)).IsFalse();
      await Assert.That(policy.IsAllowed("", SecretPermission.Read)).IsFalse();
   }

   [Test]
   public async Task PolicySupportsMidPathWildcardsBlocksNonCanonicalSlashesAndProtectsRulesList()
   {
      var policy = new SecretAccessPolicy(
         "tenant-worker",
         [
            SecretPolicyRule.Allow("payments/**", SecretPermission.Read),
            SecretPolicyRule.Deny("payments/stripe", SecretPermission.Read),
            SecretPolicyRule.Allow("tenants/**", SecretPermission.Read),
            SecretPolicyRule.Deny("tenants/*/admin", SecretPermission.Read)
         ]);

      await Assert.That(policy.IsAllowed("payments/paypal", SecretPermission.Read)).IsTrue();
      await Assert.That(policy.IsAllowed("payments//stripe", SecretPermission.Read)).IsFalse();
      await Assert.That(policy.IsAllowed("payments//paypal", SecretPermission.Read)).IsFalse();
      await Assert.That(policy.IsAllowed("tenants/acme/app", SecretPermission.Read)).IsTrue();
      await Assert.That(policy.IsAllowed("tenants/acme/admin", SecretPermission.Read)).IsFalse();
      await Assert.That(policy.Rules is SecretPolicyRule[]).IsFalse();
      await Assert.That(() => SecretPolicyRule.Allow("payments/st*", SecretPermission.Read)).Throws<ArgumentException>();
      await Assert.That(() => SecretPolicyRule.Allow("payments//stripe", SecretPermission.Read)).Throws<ArgumentException>();
   }
}
