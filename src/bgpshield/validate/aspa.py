"""
src/bgpshield/validate/aspa.py
Mathematical verification engine for ASPA path validation.
Pinning: draft-ietf-sidrops-aspa-verification-28 §6.
"""

from enum import Enum
from typing import Dict, List, Set


class HopState(Enum):
    VALID = "Valid"
    INVALID = "Invalid"
    NO_ATTESTATION = "No-Attestation"


class PathState(Enum):
    VALID = "Valid"
    INVALID = "Invalid"
    UNKNOWN = "Unknown"


def hop_eval(as_i: int, as_j: int, aspas: Dict[int, Set[int]]) -> HopState:
    """
    Evaluates directed customer-to-provider hop: as_i -> as_j.
    Checks whether customer as_i authorized provider as_j in RPKI P(as_i).
    """
    if as_i not in aspas or not aspas[as_i]:
        return HopState.NO_ATTESTATION
    if as_j in aspas[as_i]:
        return HopState.VALID
    return HopState.INVALID


def verify_aspa_path(
    path: List[int],
    aspas: Dict[int, Set[int]],
) -> PathState:
    """
    Executes Valley-Free Ramp Decomposition across an origin-first AS path:
    Path = <AS(1), AS(2), ..., AS(N)> where AS(1) is origin, AS(N) is peer.
    Pinning: draft-ietf-sidrops-aspa-verification-28 §6.
    """
    N = len(path)
    if N <= 1:
        return PathState.VALID

    # 1. Forward Up-Ramp Calculation (from origin AS(0) moving forward)
    # Hops represent customer-to-provider: path[i] -> path[i+1]
    max_up = 1
    for i in range(N - 1):
        state = hop_eval(path[i], path[i + 1], aspas)
        if state == HopState.INVALID:
            break
        max_up += 1

    min_up = 1
    for i in range(N - 1):
        state = hop_eval(path[i], path[i + 1], aspas)
        if state == HopState.VALID:
            min_up += 1
        else:
            break

    # 2. Backward Down-Ramp Calculation (from peer AS(N-1) moving backward)
    # Down-ramp hops represent provider-to-customer: customer path[j] authorizes provider path[j-1]
    max_down = 1
    for j in range(N - 1, 0, -1):
        state = hop_eval(path[j], path[j - 1], aspas)
        if state == HopState.INVALID:
            break
        max_down += 1

    min_down = 1
    for j in range(N - 1, 0, -1):
        state = hop_eval(path[j], path[j - 1], aspas)
        if state == HopState.VALID:
            min_down += 1
        else:
            break

    # 3. Path Verdict Resolution per draft §6
    # Rule A: If the maximal ramps cannot bridge the path, an Invalid hop is unavoidable
    if (max_up + max_down) <= N:
        return PathState.INVALID

    # Rule B: If both ends are strictly Valid and meet/overlap at an apex
    if (min_up + min_down) > N or (min_up == N) or (min_down == N):
        return PathState.VALID

    # Rule C: Partial adoption / missing attestations
    return PathState.UNKNOWN