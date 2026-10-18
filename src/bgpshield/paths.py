"""
src/bgpshield/paths.py
AS_PATH normalization and sanitization engine.
Pinning: draft-ietf-sidrops-aspa-verification-28 §5.2 & RFC 9774.
"""

from typing import List, Tuple


def normalize_as_path(wire_path: List[int], has_as_set: bool = False) -> Tuple[List[int], bool]:
    """
    Normalizes a raw wire BGP AS_PATH into origin-first order and collapses prepends.

    Args:
        wire_path: BGP AS_PATH as received off the wire (receiver-first, RFC 4271 §4.3).
                   The peer adjacent to the collector is at index 0.
        has_as_set: Flag indicating if the path contains an AS_SET segment (RFC 9774).

    Returns:
        A tuple of (normalized_path, is_invalid):
          - normalized_path: Origin-first list where index 0 is origin, index -1 is peer.
          - is_invalid: True if the path contains an AS_SET or cannot be normalized.
    """
    # RFC 9774 & ASPA draft §5.5: AS_SET paths immediately evaluate to Invalid
    if has_as_set:
        return ([], True)

    if not wire_path:
        return ([], False)

    # 1. Reverse wire order (receiver-first -> origin-first)
    origin_first = wire_path[::-1]

    # 2. Collapse consecutive duplicate ASNs (AS prepending)
    collapsed: List[int] = []
    for asn in origin_first:
        if not collapsed or collapsed[-1] != asn:
            collapsed.append(asn)

    return (collapsed, False)