"""Constants for fw-insight."""

import os

MAX_RULES = int(os.environ.get("MAX_RULES", "5000"))

SEVERITY_WEIGHTS = {
    "critical": 10,
    "high": 5,
    "medium": 2,
    "low": 1,
    "info": 0,
}

# Health score: the worst finding severity caps the score. Bands match the UI
# colours (>=70 green, >=40 yellow, <40 red).
SEVERITY_SCORE_CAPS = {
    "critical": 39,
    "high": 69,
    "medium": 89,
}

# Weighted-findings-per-rule at which density alone takes the score to ~37 (1/e).
SCORE_DENSITY_SCALE = 4.0

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

VENDOR_IDS = [
    "paloalto",
    "fortinet",
    "cisco_asa",
    "unifi_controller",
    "unifi_gateway",
]
