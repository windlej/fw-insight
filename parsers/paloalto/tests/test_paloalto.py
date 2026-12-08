"""Tests for Palo Alto parser."""

from pathlib import Path

import pytest

from core.models import Session
from parsers.paloalto.normalizer import normalize_paloalto
from parsers.paloalto.parser import PaloAltoParser

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class TestPaloAltoParser:
    def test_parse_minimal(self):
        parser = PaloAltoParser()
        config = (FIXTURES_DIR / "config-minimal.xml").read_text()
        ast = parser.parse(config)

        assert ast["version"] == "10.1.0"
        assert ast["hostname"] == "pa-fw-01"
        assert len(ast["address_objects"]) == 2
        assert len(ast["service_objects"]) == 1
        assert len(ast["security_policies"]) == 2
        assert len(ast["nat_rules"]) == 1
        assert len(ast["interfaces"]) == 2
        assert len(ast["zones"]) == 2

    def test_parse_medium(self):
        parser = PaloAltoParser()
        config = (FIXTURES_DIR / "config-medium.xml").read_text()
        ast = parser.parse(config)

        assert ast["hostname"] == "pa-fw-prod-01"
        assert len(ast["address_objects"]) == 7
        assert len(ast["security_policies"]) == 12
        assert len(ast["nat_rules"]) == 2
        assert len(ast["zones"]) == 5

        policy_names = [p["name"] for p in ast["security_policies"]]
        assert "Allow-Any-Any-Legacy" in policy_names
        assert "Allow-Internet-RDP" in policy_names
        assert "Deny-All" in policy_names

    def test_parse_complex(self):
        parser = PaloAltoParser()
        config = (FIXTURES_DIR / "config-complex.xml").read_text()
        ast = parser.parse(config)

        assert ast["hostname"] == "pa-fw-enterprise"
        assert ast["version"] == "11.0.1"
        assert len(ast["security_policies"]) == 27
        assert len(ast["nat_rules"]) == 5
        assert len(ast["zones"]) == 6
        assert len(ast["interfaces"]) == 7

    def test_parse_invalid_xml(self):
        parser = PaloAltoParser()
        with pytest.raises(Exception):
            parser.parse("this is not xml")

    def test_parse_missing_config(self):
        parser = PaloAltoParser()
        with pytest.raises(Exception):
            parser.parse("<root><noconfig/></root>")


class TestPaloAltoNormalizer:
    def test_normalize_minimal(self):
        parser = PaloAltoParser()
        config = (FIXTURES_DIR / "config-minimal.xml").read_text()
        ast = parser.parse(config)
        session_data = normalize_paloalto(ast)
        session = Session.model_validate(session_data)

        assert session.vendor == "paloalto"
        assert session.hostname == "pa-fw-01"
        assert session.vendor_version == "10.1.0"
        assert len(session.security_policies) == 2
        assert session.security_policies[0].action == "allow"
        assert session.security_policies[1].action == "deny"

    def test_normalize_resolves_groups(self):
        parser = PaloAltoParser()
        config = (FIXTURES_DIR / "config-medium.xml").read_text()
        ast = parser.parse(config)
        session_data = normalize_paloalto(ast)
        session = Session.model_validate(session_data)

        addr_group = next(
            (o for o in session.address_objects if o.name == "All-Servers"),
            None,
        )
        assert addr_group is not None
        assert addr_group.type == "group"
        assert addr_group.members is not None
        assert len(addr_group.members) == 3

    def test_normalize_preserves_vendor_raw(self):
        parser = PaloAltoParser()
        config = (FIXTURES_DIR / "config-minimal.xml").read_text()
        ast = parser.parse(config)
        session_data = normalize_paloalto(ast)
        session = Session.model_validate(session_data)

        assert session.security_policies[0].vendor_raw
        assert session.address_objects[0].vendor_raw

    def test_normalize_medium_findings(self):
        parser = PaloAltoParser()
        config = (FIXTURES_DIR / "config-medium.xml").read_text()
        ast = parser.parse(config)
        session_data = normalize_paloalto(ast)
        session = Session.model_validate(session_data)

        any_any = [
            p
            for p in session.security_policies
            if "any" in p.source.addresses
            and "any" in p.destination.addresses
            and p.action == "allow"
        ]
        assert len(any_any) == 1
        assert any_any[0].name == "Allow-Any-Any-Legacy"

        disabled = [p for p in session.security_policies if not p.enabled]
        assert len(disabled) == 1


class TestAppIdAndUsers:
    CONFIG = """<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys2">
<rulebase><security><rules>
<entry name="web"><from><member>trust</member></from><to><member>any</member></to>
<source><member>any</member></source><destination><member>any</member></destination>
<source-user><member>corp\\alice</member></source-user>
<application><member>ssl</member><member>web-browsing</member></application>
<service><member>service-https</member></service><action>allow</action></entry>
</rules></security></rulebase></entry></vsys></entry></devices></config>"""

    def _rule(self):
        parser = PaloAltoParser()
        session = Session.model_validate(normalize_paloalto(parser.parse(self.CONFIG)))
        return session.security_policies[0]

    def test_applications_captured(self):
        assert self._rule().applications == ["ssl", "web-browsing"]

    def test_source_users_captured(self):
        assert self._rule().source.users == ["corp\\alice"]

    def test_vsys_is_rulebase(self):
        assert self._rule().rulebase == "vsys2"

    def test_any_zone_is_empty(self):
        assert self._rule().destination.zones == []

    def test_predefined_service_resolved(self):
        svc = self._rule().services
        assert [(s.protocol, s.ports) for s in svc] == [("tcp", ["443"])]
