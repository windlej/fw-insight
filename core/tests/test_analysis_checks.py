"""Tests for core.analysis checks."""

from core.analysis.registry import run_checks
from core.models import (
    RuleEndpoint,
    SecurityPolicy,
    ServiceRef,
    Session,
)


def _make_session(policies):
    return Session(vendor="test", security_policies=policies)


def _make_policy(
    id="1",
    position=1,
    src_addrs=None,
    dst_addrs=None,
    services=None,
    action="allow",
    enabled=True,
    log_end=False,
    log_start=False,
):
    return SecurityPolicy(
        id=id,
        name=f"policy-{id}",
        position=position,
        source=RuleEndpoint(addresses=src_addrs or []),
        destination=RuleEndpoint(addresses=dst_addrs or []),
        services=services or [ServiceRef(protocol="any")],
        action=action,
        enabled=enabled,
        logging={"log_start": log_start, "log_end": log_end},
    )


class TestAnyAnyAllow:
    def test_detects_any_any(self):
        p = _make_policy(
            src_addrs=["any"], dst_addrs=["any"], services=[ServiceRef(protocol="any")]
        )
        findings = run_checks(_make_session([p]))
        fw001 = [f for f in findings if f.check_id == "FW-001"]
        assert len(fw001) == 1
        assert fw001[0].entity_id == "1"

    def test_ignores_deny(self):
        p = _make_policy(src_addrs=["any"], dst_addrs=["any"], action="deny")
        findings = run_checks(_make_session([p]))
        fw001 = [f for f in findings if f.check_id == "FW-001"]
        assert len(fw001) == 0

    def test_ignores_disabled(self):
        p = _make_policy(src_addrs=["any"], dst_addrs=["any"], enabled=False)
        findings = run_checks(_make_session([p]))
        fw001 = [f for f in findings if f.check_id == "FW-001"]
        assert len(fw001) == 0

    def test_ignores_specific_source(self):
        p = _make_policy(src_addrs=["10.0.0.0/8"], dst_addrs=["any"])
        findings = run_checks(_make_session([p]))
        fw001 = [f for f in findings if f.check_id == "FW-001"]
        assert len(fw001) == 0

    def test_ignores_specific_destination(self):
        p = _make_policy(src_addrs=["any"], dst_addrs=["10.0.0.1/32"])
        findings = run_checks(_make_session([p]))
        fw001 = [f for f in findings if f.check_id == "FW-001"]
        assert len(fw001) == 0

    def test_ignores_specific_service(self):
        p = _make_policy(
            src_addrs=["any"],
            dst_addrs=["any"],
            services=[ServiceRef(protocol="tcp", ports=["80"])],
        )
        findings = run_checks(_make_session([p]))
        fw001 = [f for f in findings if f.check_id == "FW-001"]
        assert len(fw001) == 0


class TestLoggingDisabled:
    def test_finds_allow_without_log_end(self):
        p = _make_policy(log_end=False)
        findings = run_checks(_make_session([p]))
        fw004 = [f for f in findings if f.check_id == "FW-004"]
        assert len(fw004) == 1

    def test_ignores_with_log_end(self):
        p = _make_policy(log_end=True)
        findings = run_checks(_make_session([p]))
        fw004 = [f for f in findings if f.check_id == "FW-004"]
        assert len(fw004) == 0

    def test_ignores_deny(self):
        p = _make_policy(action="deny", log_end=False)
        findings = run_checks(_make_session([p]))
        fw004 = [f for f in findings if f.check_id == "FW-004"]
        assert len(fw004) == 0

    def test_ignores_disabled(self):
        p = _make_policy(enabled=False, log_end=False)
        findings = run_checks(_make_session([p]))
        fw004 = [f for f in findings if f.check_id == "FW-004"]
        assert len(fw004) == 0


class TestLargeCidr:
    def test_detects_large_cidr(self):
        p = _make_policy(src_addrs=["10.0.0.0/8"], dst_addrs=["10.0.0.1/32"])
        findings = run_checks(_make_session([p]))
        fw003 = [f for f in findings if f.check_id == "FW-003"]
        assert len(fw003) == 1

    def test_ignores_small_cidr(self):
        p = _make_policy(src_addrs=["10.0.0.0/24"], dst_addrs=["10.0.0.1/32"])
        findings = run_checks(_make_session([p]))
        fw003 = [f for f in findings if f.check_id == "FW-003"]
        assert len(fw003) == 0

    def test_ignores_any(self):
        p = _make_policy(src_addrs=["any"], dst_addrs=["10.0.0.1/32"])
        findings = run_checks(_make_session([p]))
        fw003 = [f for f in findings if f.check_id == "FW-003"]
        assert len(fw003) == 0

    def test_ignores_disabled(self):
        p = _make_policy(src_addrs=["10.0.0.0/8"], enabled=False)
        findings = run_checks(_make_session([p]))
        fw003 = [f for f in findings if f.check_id == "FW-003"]
        assert len(fw003) == 0

    def test_large_cidr_in_destination(self):
        p = _make_policy(src_addrs=["10.0.0.1/32"], dst_addrs=["10.0.0.0/8"])
        findings = run_checks(_make_session([p]))
        fw003 = [f for f in findings if f.check_id == "FW-003"]
        assert len(fw003) == 1


class TestInternetExposure:
    def test_detects_exposure(self):
        p = _make_policy(
            src_addrs=["any"],
            dst_addrs=["10.0.0.1/32"],
            services=[ServiceRef(protocol="tcp", ports=["80"])],
        )
        findings = run_checks(_make_session([p]))
        fw002 = [f for f in findings if f.check_id == "FW-002"]
        assert len(fw002) == 1

    def test_ignores_public_destination(self):
        p = _make_policy(src_addrs=["any"], dst_addrs=["1.1.1.1"])
        findings = run_checks(_make_session([p]))
        fw002 = [f for f in findings if f.check_id == "FW-002"]
        assert len(fw002) == 0

    def test_ignores_any_destination(self):
        p = _make_policy(src_addrs=["any"], dst_addrs=["any"])
        findings = run_checks(_make_session([p]))
        fw002 = [f for f in findings if f.check_id == "FW-002"]
        assert len(fw002) == 0

    def test_ignores_specific_source(self):
        p = _make_policy(src_addrs=["192.168.1.0/24"], dst_addrs=["10.0.0.1/32"])
        findings = run_checks(_make_session([p]))
        fw002 = [f for f in findings if f.check_id == "FW-002"]
        assert len(fw002) == 0

    def test_ignores_deny(self):
        p = _make_policy(src_addrs=["any"], dst_addrs=["10.0.0.1/32"], action="deny")
        findings = run_checks(_make_session([p]))
        fw002 = [f for f in findings if f.check_id == "FW-002"]
        assert len(fw002) == 0

    def test_ignores_disabled(self):
        p = _make_policy(src_addrs=["any"], dst_addrs=["10.0.0.1/32"], enabled=False)
        findings = run_checks(_make_session([p]))
        fw002 = [f for f in findings if f.check_id == "FW-002"]
        assert len(fw002) == 0

    def test_detects_0_0_0_0_source(self):
        p = _make_policy(src_addrs=["0.0.0.0/0"], dst_addrs=["192.168.1.1"])
        findings = run_checks(_make_session([p]))
        fw002 = [f for f in findings if f.check_id == "FW-002"]
        assert len(fw002) == 1


class TestRedundancy:
    def test_detects_duplicate(self):
        p1 = _make_policy(id="1", position=1, src_addrs=["10.0.0.0/8"], dst_addrs=["any"])
        p2 = _make_policy(id="2", position=2, src_addrs=["10.0.0.0/8"], dst_addrs=["any"])
        findings = run_checks(_make_session([p1, p2]))
        fw006 = [f for f in findings if f.check_id == "FW-006"]
        assert len(fw006) == 1
        assert fw006[0].entity_id == "2"

    def test_no_duplicate(self):
        p1 = _make_policy(id="1", position=1, src_addrs=["10.0.0.0/8"], dst_addrs=["any"])
        p2 = _make_policy(id="2", position=2, src_addrs=["192.168.0.0/16"], dst_addrs=["any"])
        findings = run_checks(_make_session([p1, p2]))
        fw006 = [f for f in findings if f.check_id == "FW-006"]
        assert len(fw006) == 0


class TestShadowing:
    def test_detects_shadowed(self):
        p1 = _make_policy(id="1", position=1, src_addrs=["any"], dst_addrs=["any"])
        p2 = _make_policy(id="2", position=2, src_addrs=["10.0.0.0/8"], dst_addrs=["10.0.0.1/32"])
        findings = run_checks(_make_session([p1, p2]))
        fw005 = [f for f in findings if f.check_id == "FW-005"]
        assert len(fw005) == 1
        assert fw005[0].entity_id == "2"
        assert fw005[0].related_entity_ids == ["1"]

    def test_no_shadow_different_action(self):
        p1 = _make_policy(id="1", position=1, src_addrs=["any"], dst_addrs=["any"], action="deny")
        p2 = _make_policy(
            id="2", position=2, src_addrs=["10.0.0.0/8"], dst_addrs=["10.0.0.1/32"], action="allow"
        )
        findings = run_checks(_make_session([p1, p2]))
        fw005 = [f for f in findings if f.check_id == "FW-005"]
        assert len(fw005) == 0

    def test_no_shadow_disabled(self):
        p1 = _make_policy(id="1", position=1, src_addrs=["any"], dst_addrs=["any"], enabled=False)
        p2 = _make_policy(id="2", position=2, src_addrs=["10.0.0.0/8"], dst_addrs=["10.0.0.1/32"])
        findings = run_checks(_make_session([p1, p2]))
        fw005 = [f for f in findings if f.check_id == "FW-005"]
        assert len(fw005) == 0

    def test_no_shadow_non_overlapping(self):
        p1 = _make_policy(id="1", position=1, src_addrs=["10.0.0.0/8"], dst_addrs=["any"])
        p2 = _make_policy(id="2", position=2, src_addrs=["192.168.0.0/16"], dst_addrs=["any"])
        findings = run_checks(_make_session([p1, p2]))
        fw005 = [f for f in findings if f.check_id == "FW-005"]
        assert len(fw005) == 0


def _ids(findings, check_id):
    return [(f.entity_id, f.related_entity_ids) for f in findings if f.check_id == check_id]


class TestShadowingRegressions:
    """Each test reproduces a false positive/negative found running the fixtures."""

    def test_different_ports_not_shadowed(self):
        # FortiGate fixture: HTTPS rule reported as shadowed by HTTP rule
        p1 = _make_policy(id="1", position=1, services=[ServiceRef(protocol="tcp", ports=["80"])])
        p2 = _make_policy(id="2", position=2, services=[ServiceRef(protocol="tcp", ports=["443"])])
        findings = run_checks(_make_session([p1, p2]))
        assert _ids(findings, "FW-005") == []
        assert _ids(findings, "FW-006") == []

    def test_specific_source_does_not_cover_any(self):
        # FortiGate fixture: source "any" rule shadowed by a 10.1.0.0/16 rule
        p1 = _make_policy(id="1", position=1, src_addrs=["10.1.0.0/16"], dst_addrs=["any"])
        p2 = _make_policy(id="2", position=2, src_addrs=["any"], dst_addrs=["10.100.10.50/32"])
        assert _ids(run_checks(_make_session([p1, p2])), "FW-005") == []

    def test_port_range_covers_port(self):
        p1 = _make_policy(
            id="1", position=1, services=[ServiceRef(protocol="tcp", ports=["1-1024"])]
        )
        p2 = _make_policy(id="2", position=2, services=[ServiceRef(protocol="tcp", ports=["443"])])
        assert _ids(run_checks(_make_session([p1, p2])), "FW-005") == [("2", ["1"])]

    def test_union_of_addresses_covers(self):
        p1 = _make_policy(
            id="1", position=1, src_addrs=["10.0.0.0/25", "10.0.0.128/25", "10.0.1.0/24"]
        )
        p2 = _make_policy(id="2", position=2, src_addrs=["10.0.0.0/24"])
        assert _ids(run_checks(_make_session([p1, p2])), "FW-005") == [("2", ["1"])]

    def test_address_range_covers_host(self):
        p1 = _make_policy(id="1", position=1, dst_addrs=["10.0.0.1-10.0.0.100"])
        p2 = _make_policy(id="2", position=2, dst_addrs=["10.0.0.50/32"])
        p3 = _make_policy(id="3", position=3, dst_addrs=["10.0.0.150/32"])
        assert _ids(run_checks(_make_session([p1, p2, p3])), "FW-005") == [("2", ["1"])]

    def test_zones_respected(self):
        def zp(id, pos, src_zone):
            p = _make_policy(id=id, position=pos)
            p.source.zones = [src_zone]
            return p

        findings = run_checks(_make_session([zp("1", 1, "trust"), zp("2", 2, "dmz")]))
        assert _ids(findings, "FW-005") == []
        assert _ids(findings, "FW-006") == []

    def test_any_zone_covers_specific_zone(self):
        p1 = _make_policy(id="1", position=1)
        p2 = _make_policy(id="2", position=2, src_addrs=["10.0.0.0/8"])
        p2.source.zones = ["trust"]
        assert _ids(run_checks(_make_session([p1, p2])), "FW-005") == [("2", ["1"])]

    def test_different_rulebases_never_shadow(self):
        # ASA fixture: rules in OUTSIDE-IN compared against rules in INSIDE-OUT
        p1 = _make_policy(id="1", position=1)
        p1.rulebase = "OUTSIDE-IN"
        p2 = _make_policy(id="2", position=2, src_addrs=["10.0.0.0/8"])
        p2.rulebase = "INSIDE-OUT"
        findings = run_checks(_make_session([p1, p2]))
        assert _ids(findings, "FW-005") == [] and _ids(findings, "FW-007") == []

    def test_different_applications_not_shadowed(self):
        p1 = _make_policy(id="1", position=1)
        p1.applications = ["ssl"]
        p2 = _make_policy(id="2", position=2)
        p2.applications = ["web-browsing"]
        findings = run_checks(_make_session([p1, p2]))
        assert _ids(findings, "FW-005") == [] and _ids(findings, "FW-006") == []

    def test_conflicting_action_reported_as_fw007(self):
        p1 = _make_policy(id="1", position=1, action="deny")
        p2 = _make_policy(id="2", position=2, src_addrs=["10.0.0.0/8"], action="allow")
        findings = run_checks(_make_session([p1, p2]))
        assert _ids(findings, "FW-005") == []
        assert _ids(findings, "FW-007") == [("2", ["1"])]

    def test_exact_duplicate_only_reported_once(self):
        p1 = _make_policy(id="1", position=1, src_addrs=["10.0.0.0/8"])
        p2 = _make_policy(id="2", position=2, src_addrs=["10.0.0.0/8"])
        findings = run_checks(_make_session([p1, p2]))
        assert _ids(findings, "FW-006") == [("2", ["1"])]
        assert _ids(findings, "FW-005") == []

    def test_scheduled_rule_does_not_cover_always_rule(self):
        p1 = _make_policy(id="1", position=1)
        p1.schedule = "business-hours"
        p2 = _make_policy(id="2", position=2, src_addrs=["10.0.0.0/8"])
        assert _ids(run_checks(_make_session([p1, p2])), "FW-005") == []

    def test_ipv6_handled(self):
        p1 = _make_policy(id="1", position=1, src_addrs=["2001:db8::/32"])
        p2 = _make_policy(id="2", position=2, src_addrs=["2001:db8:1::/48"])
        p3 = _make_policy(id="3", position=3, src_addrs=["10.0.0.0/8"])
        assert _ids(run_checks(_make_session([p1, p2, p3])), "FW-005") == [("2", ["1"])]


class TestRedundancyRegressions:
    def test_different_ports_not_duplicates(self):
        # ASA fixture: tcp/25 and tcp/587 reported as "exact duplicates"
        p1 = _make_policy(id="1", position=1, services=[ServiceRef(protocol="tcp", ports=["25"])])
        p2 = _make_policy(id="2", position=2, services=[ServiceRef(protocol="tcp", ports=["587"])])
        assert _ids(run_checks(_make_session([p1, p2])), "FW-006") == []

    def test_address_order_irrelevant(self):
        p1 = _make_policy(id="1", position=1, src_addrs=["10.0.0.0/8", "192.168.0.0/16"])
        p2 = _make_policy(id="2", position=2, src_addrs=["192.168.0.0/16", "10.0.0.0/8"])
        assert _ids(run_checks(_make_session([p1, p2])), "FW-006") == [("2", ["1"])]
