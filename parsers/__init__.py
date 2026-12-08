"""Parser package - auto-registers all vendor parsers."""

from parsers.base import (
    ParseError,
    VendorAST,
    VendorParser,
    auto_detect_vendor,
    get_parser,
    list_parsers,
    register_parser,
)
from parsers.cisco_asa import CiscoASAParser
from parsers.fortinet import FortinetParser
from parsers.paloalto import PaloAltoParser

register_parser(PaloAltoParser)
register_parser(FortinetParser)
register_parser(CiscoASAParser)

__all__ = [
    "VendorParser",
    "VendorAST",
    "ParseError",
    "register_parser",
    "get_parser",
    "list_parsers",
    "auto_detect_vendor",
]
