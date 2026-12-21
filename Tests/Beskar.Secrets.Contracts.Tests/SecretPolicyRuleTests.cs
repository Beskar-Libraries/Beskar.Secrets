using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Contracts.Tests;

public sealed class SecretPolicyRuleTests
{
   [Test]
   public async Task GlobPatternsMatchExactSingleSegmentAndSubtreePaths()
   {
      var exact = SecretPolicyRule.Allow("payments/stripe", SecretPermission.Read);
      var single = SecretPolicyRule.Allow("payments/*", SecretPermission.Read);
      var subtree = SecretPolicyRule.Allow("payments/**", SecretPermission.Read);
      var all = SecretPolicyRule.Allow("**", SecretPermission.Read);

      await Assert.That(exact.MatchesPath("payments/stripe")).IsTrue();
      await Assert.That(exact.MatchesPath("payments/other")).IsFalse();

      await Assert.That(single.MatchesPath("payments/stripe")).IsTrue();
      await Assert.That(single.MatchesPath("payments/nested/stripe")).IsFalse();

      await Assert.That(subtree.MatchesPath("payments")).IsTrue();
      await Assert.That(subtree.MatchesPath("payments/stripe")).IsTrue();
      await Assert.That(subtree.MatchesPath("payments/nested/stripe")).IsTrue();
      await Assert.That(subtree.MatchesPath("payments2/stripe")).IsFalse();

      await Assert.That(all.MatchesPath("any/deep/secret")).IsTrue();
   }

   [Test]
   public async Task ExplicitDenyOverridesAllowAndDefaultIsDeny()
   {
      var policy = new SecretAccessPolicy(
         "payments-service",
         [
            SecretPolicyRule.Allow("payments/**", SecretPermission.Read | SecretPermission.Write),
            SecretPolicyRule.Deny("payments/admin/**", SecretPermission.All)
         ]);

      await Assert.That(policy.IsAllowed("payments/stripe", SecretPermission.Read)).IsTrue();
      await Assert.That(policy.IsAllowed("payments/stripe", SecretPermission.Delete)).IsFalse();
      await Assert.That(policy.IsAllowed("payments/admin/root", SecretPermission.Read)).IsFalse();
      await Assert.That(policy.IsAllowed("billing/invoice", SecretPermission.Read)).IsFalse();
   }
}
