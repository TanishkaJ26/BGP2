"""
src/bgpshield/detect/leaks.py
Route leak detection engine implementing RFC 7908 valley-free validation
using CAIDA AS-Relationships (Serial-2).
"""

from enum import Enum
import logging
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
import pyarrow.parquet as pq

logger = logging.getLogger(__name__)


class LinkRel(Enum):
    C2P = "c2p"  # Customer to Provider
    P2C = "p2c"  # Provider to Customer
    P2P = "p2p"  # Lateral Peer to Peer
    UNKNOWN = "unknown"


def load_caida_relationships(
    as_rel_parquet_path: Path,
) -> Dict[Tuple[int, int], LinkRel]:
    """
    Loads CAIDA AS-Relationships into a fast lookup table: (as1, as2) -> LinkRel.
    In CAIDA Serial-2:
      as1|as2|-1 means as1 is provider, as2 is customer
      as1|as2|0  means as1 and as2 are peers
    """
    table = pq.read_table(as_rel_parquet_path)
    pydict = table.to_pydict()
    rel_map: Dict[Tuple[int, int], LinkRel] = {}

    as1_list = pydict["as1"]
    as2_list = pydict["as2"]
    rel_types = pydict["rel_type"]

    for as1, as2, rel in zip(as1_list, as2_list, rel_types):
        if rel == -1:
            # as1 is provider of as2
            rel_map[(as2, as1)] = LinkRel.C2P  # as2 -> as1 is customer to provider
            rel_map[(as1, as2)] = LinkRel.P2C  # as1 -> as2 is provider to customer
        elif rel == 0:
            rel_map[(as1, as2)] = LinkRel.P2P
            rel_map[(as2, as1)] = LinkRel.P2P

    logger.info("Loaded %d directed relationships from CAIDA", len(rel_map))
    return rel_map


def classify_hop(
    as_i: int, as_j: int, rel_map: Dict[Tuple[int, int], LinkRel]
) -> LinkRel:
    """Classifies directed hop as_i -> as_j using inferred relationships."""
    return rel_map.get((as_i, as_j), LinkRel.UNKNOWN)


def detect_valley_free_leak(
    path: List[int], rel_map: Dict[Tuple[int, int], LinkRel]
) -> Tuple[bool, Optional[int], Optional[str]]:
    """
    Evaluates an origin-first AS path: <AS(1), AS(2), ..., AS(N)>.
    Returns (is_leak, leak_as, leak_reason).

    Gao-Rexford / RFC 7908 Valley-Free Rule:
    Once a down-ramp (p2c) or lateral (p2p) hop is encountered,
    no subsequent customer-to-provider (c2p) or lateral (p2p) hop is allowed.
    """
    N = len(path)
    if N <= 2:
        return False, None, None

    down_ramp_started = False
    peer_seen = False

    for i in range(N - 1):
        as_curr = path[i]
        as_next = path[i + 1]
        rel = classify_hop(as_curr, as_next, rel_map)

        if rel == LinkRel.P2C:
            down_ramp_started = True

        elif rel == LinkRel.P2P:
            if peer_seen:
                # Multiple lateral peer hops violate valley-free rules
                return True, as_curr, "multiple_p2p_hops"
            if down_ramp_started:
                # Lateral peer hop after a provider-to-customer descent is a valley
                return True, as_curr, "p2p_after_p2c"
            peer_seen = True

        elif rel == LinkRel.C2P:
            if down_ramp_started:
                # Customer-to-provider hop after entering the down-ramp is an RFC 7908 leak
                return True, as_curr, "c2p_after_p2c"
            if peer_seen:
                # Ascending after a peer link is an RFC 7908 leak
                return True, as_curr, "c2p_after_p2p"

    return False, None, None