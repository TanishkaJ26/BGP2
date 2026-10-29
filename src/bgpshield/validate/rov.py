"""
src/bgpshield/validate/rov.py
Route Origin Validation (ROV) engine pinned to RFC 6811.
Evaluates (prefix, origin_asn) pairs against Validated ROA Payloads (VRPs).
"""

from enum import Enum
import ipaddress
import logging
from pathlib import Path
from typing import Dict, List, Set, Tuple
import pyarrow.parquet as pq

logger = logging.getLogger(__name__)


class RovState(Enum):
    VALID = "Valid"
    INVALID = "Invalid"
    NOT_FOUND = "NotFound"


class RovEngine:
    """
    In-memory prefix radix/trie table optimized for RFC 6811 evaluation.
    Maps IP network prefixes to lists of (max_length, origin_asn).
    """

    def __init__(self) -> None:
        self.ipv4_roas: Dict[ipaddress.IPv4Network, List[Tuple[int, int]]] = {}
        self.ipv6_roas: Dict[ipaddress.IPv6Network, List[Tuple[int, int]]] = {}

    def add_vrp(self, prefix_str: str, max_length: int, origin_asn: int) -> None:
        """Adds a single VRP to the lookup tree."""
        try:
            net = ipaddress.ip_network(prefix_str, strict=False)
            target = self.ipv4_roas if net.version == 4 else self.ipv6_roas
            if net not in target:
                target[net] = []
            target[net].append((max_length, origin_asn))
        except ValueError:
            logger.debug("Skipping invalid prefix: %s", prefix_str)

    def load_vrps_from_parquet(self, vrp_parquet_path: Path) -> int:
        """Loads VRP records directly from a partitioned Parquet table."""
        table = pq.read_table(vrp_parquet_path)
        pydict = table.to_pydict()
        count = 0
        for prefix, max_len, origin in zip(
            pydict["prefix"], pydict["max_length"], pydict["origin_asn"]
        ):
            self.add_vrp(prefix, max_len, origin)
            count += 1
        logger.info("Loaded %d VRPs into ROV engine", count)
        return count

    def validate_origin(self, prefix_str: str, origin_asn: int) -> RovState:
        """
        Executes RFC 6811 Route Origin Validation on an announced prefix and origin ASN.
        """
        try:
            route_net = ipaddress.ip_network(prefix_str, strict=False)
        except ValueError:
            return RovState.NOT_FOUND

        table = self.ipv4_roas if route_net.version == 4 else self.ipv6_roas
        route_len = route_net.prefixlen

        # 1. Identify all covering VRP prefixes (supernets and exact matches)
        covering_entries: List[Tuple[int, int]] = []
        for vrp_net, rules in table.items():
            if route_net.subnet_of(vrp_net):
                covering_entries.extend(rules)

        # 2. State Resolution per RFC 6811 §2
        if not covering_entries:
            return RovState.NOT_FOUND

        # Check for at least one validating ROA payload
        for max_len, allowed_asn in covering_entries:
            if allowed_asn == origin_asn and route_len <= max_len:
                return RovState.VALID

        return RovState.INVALID