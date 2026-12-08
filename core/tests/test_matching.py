"""Tests for core.analysis.matching."""

from core.analysis.matching import compile_addresses, compile_services
from core.models import ServiceRef


def addrs(*a):
    return compile_addresses(tuple(a))


def svcs(*s):
    return compile_services([ServiceRef(protocol=p, ports=list(ports)) for p, ports in s])


class TestAddresses:
    def test_any_contains_everything(self):
        assert addrs("any").contains(addrs("10.0.0.0/8"))
        assert addrs("any").contains(addrs("2001:db8::/32"))
        assert addrs("any").contains(addrs("mail.example.com"))

    def test_specific_never_contains_any(self):
        assert not addrs("0.0.0.0/0").contains(addrs("any"))  # any includes IPv6

    def test_v4_does_not_contain_v6(self):
        assert not addrs("0.0.0.0/0").contains(addrs("::/0"))

    def test_adjacent_ranges_merge(self):
        assert addrs("10.0.0.0/25", "10.0.0.128/25").contains(addrs("10.0.0.0/24"))

    def test_gap_not_covered(self):
        assert not addrs("10.0.0.0/25", "10.0.1.0/24").contains(addrs("10.0.0.0/23"))

    def test_netmask_notation(self):
        assert addrs("10.0.0.0 255.255.255.0").contains(addrs("10.0.0.5"))

    def test_fqdn_is_opaque(self):
        assert addrs("mail.example.com").contains(addrs("MAIL.example.com"))
        assert not addrs("10.0.0.0/8").contains(addrs("mail.example.com"))


class TestServices:
    def test_any_protocol(self):
        assert svcs(("any", [])).contains(svcs(("tcp", ["443"])))
        assert not svcs(("tcp", [])).contains(svcs(("any", [])))

    def test_tcp_all_ports(self):
        assert svcs(("tcp", [])).contains(svcs(("tcp", ["443"])))
        assert not svcs(("tcp", [])).contains(svcs(("udp", ["53"])))

    def test_asa_operators(self):
        assert svcs(("tcp", ["lt_1024"])).contains(svcs(("tcp", ["443"])))
        assert not svcs(("tcp", ["lt_1024"])).contains(svcs(("tcp", ["1024"])))
        assert svcs(("tcp", ["gt_1023"])).contains(svcs(("tcp", ["8080"])))
        assert not svcs(("tcp", ["neq_80"])).contains(svcs(("tcp", ["80"])))
        assert svcs(("tcp", ["neq_80"])).contains(svcs(("tcp", ["81-90"])))

    def test_tcp_udp_alias(self):
        assert svcs(("tcp-udp", ["53"])).contains(svcs(("udp", ["53"])))

    def test_fortinet_dst_src_port_syntax(self):
        assert svcs(("tcp", ["8000-9000:1024-65535"])).contains(svcs(("tcp", ["8443"])))

    def test_named_port_is_opaque(self):
        assert svcs(("tcp", ["custom-app"])).contains(svcs(("tcp", ["custom-app"])))
        assert not svcs(("tcp", ["1-65535"])).contains(svcs(("tcp", ["custom-app"])))

    def test_asa_named_ports(self):
        assert svcs(("tcp", ["lt_1024"])).contains(svcs(("tcp", ["www"])))
        assert svcs(("tcp", ["80"])).contains(svcs(("tcp", ["www"])))
        assert svcs(("tcp", ["www-https"])).contains(svcs(("tcp", ["https"])))
        assert not svcs(("tcp", ["https"])).contains(svcs(("tcp", ["www"])))
