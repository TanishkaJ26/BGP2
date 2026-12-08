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


_V4_MASKS = [(((1 << 32) - 1) ^ ((1 << (32 - p)) - 1)) for p in range(33)]
_V6_MASKS = [(((1 << 128) - 1) ^ ((1 << (128 - p)) - 1)) for p in range(129)]


class RovEngine:
    """
    In-memory prefix length-indexed table optimized for RFC 6811 evaluation.
    Maps (version, prefix_len, network_int) to lists of (max_length, origin_asn).
    """

    def __init__(self) -> None:
        self._v4_by_len: Dict[int, Dict[int, List[Tuple[int, int]]]] = {}
        self._v6_by_len: Dict[int, Dict[int, List[Tuple[int, int]]]] = {}
        self._v4_lens: Tuple[int, ...] = ()
        self._v6_lens: Tuple[int, ...] = ()
        self._lens_dirty: bool = False
        self._covering_cache: Dict[str, Tuple[int, List[Tuple[int, int]]]] = {}

    def add_vrp(self, prefix_str: str, max_length: int, origin_asn: int) -> None:
        """Adds a single VRP to the lookup tree."""
        try:
            net = ipaddress.ip_network(prefix_str, strict=False)
            plen = net.prefixlen
            net_int = int(net.network_address)
            by_len = self._v4_by_len if net.version == 4 else self._v6_by_len
            bucket = by_len.get(plen)
            if bucket is None:
                bucket = {}
                by_len[plen] = bucket
                self._lens_dirty = True
            rules = bucket.get(net_int)
            if rules is None:
                bucket[net_int] = [(max_length, origin_asn)]
            else:
                rules.append((max_length, origin_asn))
            if self._covering_cache:
                self._covering_cache.clear()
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

    def _refresh_lengths(self) -> None:
        self._v4_lens = tuple(sorted(self._v4_by_len.keys(), reverse=True))
        self._v6_lens = tuple(sorted(self._v6_by_len.keys(), reverse=True))
        self._lens_dirty = False

    def validate_origin(self, prefix_str: str, origin_asn: int) -> RovState:
        """
        Executes RFC 6811 Route Origin Validation on an announced prefix and origin ASN.
        """
        cached = self._covering_cache.get(prefix_str)
        if cached is None:
            try:
                route_net = ipaddress.ip_network(prefix_str, strict=False)
            except ValueError:
                return RovState.NOT_FOUND

            if self._lens_dirty:
                self._refresh_lengths()

            route_len = route_net.prefixlen
            route_int = int(route_net.network_address)
            if route_net.version == 4:
                by_len = self._v4_by_len
                lens = self._v4_lens
                masks = _V4_MASKS
            else:
                by_len = self._v6_by_len
                lens = self._v6_lens
                masks = _V6_MASKS

            # Identify all covering VRP prefixes (supernets and exact matches)
            covering_entries: List[Tuple[int, int]] = []
            for plen in lens:
                if plen <= route_len:
                    rules = by_len[plen].get(route_int & masks[plen])
                    if rules is not None:
                        covering_entries.extend(rules)

            if len(self._covering_cache) < 1_500_000:
                self._covering_cache[prefix_str] = (route_len, covering_entries)
        else:
            route_len, covering_entries = cached

        # State Resolution per RFC 6811 §2
        if not covering_entries:
            return RovState.NOT_FOUND

        # Check for at least one validating ROA payload
        for max_len, allowed_asn in covering_entries:
            if allowed_asn == origin_asn and route_len <= max_len:
                return RovState.VALID

        return RovState.INVALID