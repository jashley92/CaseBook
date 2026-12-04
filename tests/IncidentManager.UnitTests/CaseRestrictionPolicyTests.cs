using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Cases;
using IncidentManager.Domain.Enums;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// The restriction rules match user ids the way the case's team does (Case.SameUser, BUG-711): an id in other casing
/// is the same person. Otherwise an IC whose stored id differs in casing was demoted to analyst when they restricted
/// their own case, and couldn't lift the restriction.
/// </summary>
public class CaseRestrictionPolicyTests
{
    [Fact]
    public void The_incident_commander_in_other_casing_keeps_access_and_may_lift()
    {
        var ic = new FakeUser(@"CORP\jsmith");

        CaseRestrictionPolicy.KeepsAccess(ic, @"corp\JSmith", []).Should().BeTrue();
        CaseRestrictionPolicy.CanLift(ic, @"corp\JSmith").Should().BeTrue();
    }

    [Fact]
    public void An_assignee_in_other_casing_keeps_access()
    {
        CaseRestrictionPolicy.KeepsAccess(new FakeUser(@"CORP\jsmith"), null, [@"corp\JSmith"]).Should().BeTrue();
    }

    [Fact]
    public void Someone_else_neither_keeps_access_nor_may_lift()
    {
        var other = new FakeUser(@"CORP\other");

        CaseRestrictionPolicy.KeepsAccess(other, @"corp\JSmith", [@"corp\JSmith"]).Should().BeFalse();
        CaseRestrictionPolicy.CanLift(other, @"corp\JSmith").Should().BeFalse();
    }

    private sealed class FakeUser(string id) : ICurrentUser
    {
        public string UserId => id;
        public string DisplayName => id;
        public string? UserPrincipalName => null;
        public string? Email => null;
        public bool IsAuthenticated => true;
        public IReadOnlySet<AppRole> Roles => new HashSet<AppRole>();
        public bool IsInRole(AppRole role) => false;
        public IReadOnlySet<Permission> Permissions => new HashSet<Permission> { Permission.EditCases };
        public bool Has(Permission permission) => Permissions.Contains(permission);
    }
}
