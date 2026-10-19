"""
tests/test_aspa.py
Unit tests verifying the ASPA state machine and ramp decomposition.
Pinning: draft-ietf-sidrops-aspa-verification-28 §6.
"""

from bgpshield.paths import normalize_as_path
from bgpshield.validate.aspa import PathState, hop_eval, HopState, verify_aspa_path


def test_hop_evaluation_states():
    aspas = {
        100: {9498},  # AS100 authorizes Airtel (AS9498)
    }
    # Valid hop
    assert hop_eval(100, 9498, aspas) == HopState.VALID
    # Invalid hop (missing provider)
    assert hop_eval(100, 9999, aspas) == HopState.INVALID
    # No-Attestation (AS9498 publishes nothing)
    assert hop_eval(9498, 3356, aspas) == HopState.NO_ATTESTATION


def test_path_partial_deployment_unknown():
    # Wire path: [7018, 3356, 9498, 100] -> Normalized: [100, 9498, 3356, 7018]
    wire = [7018, 3356, 9498, 100]
    norm, _ = normalize_as_path(wire)

    # Real-world state: only AS100 publishes, upstream transit publishes nothing
    aspas = {100: {9498}}
    verdict = verify_aspa_path(norm, aspas)

    # Missing attestations on the transit ramp degrade the path to Unknown
    assert verdict == PathState.UNKNOWN


def test_path_route_leak_invalid():
    # Route detours through unauthorized AS9999
    # Peer AS7018 authorizes AS3356 (down-ramp is bounded)
    wire = [7018, 3356, 9999, 100]
    norm, _ = normalize_as_path(wire)

    aspas = {
        100: {9498},   # AS100 only authorizes AS9498 (hop 100 -> 9999 is Invalid)
        7018: {3356},  # AS7018 authorizes AS3356
        3356: {9999},  # Down-ramp terminates at 9999
        9999: {8888},  # AS9999 only authorizes AS8888 (hop 9999 -> 100 is Invalid)
    }
    # max_up = 1 (fails at 100->9999)
    # max_down = 3 (7018->3356 valid, 3356->9999 valid)
    # max_up (1) + max_down (3) = 4 <= 4 => Invalid
    verdict = verify_aspa_path(norm, aspas)
    assert verdict == PathState.INVALID


def test_path_full_attestation_valid():
    # S1/S2 counterfactual: upstream providers also publish records
    wire = [7018, 3356, 9498, 100]
    norm, _ = normalize_as_path(wire)

    aspas = {
        100: {9498},
        9498: {3356},
        7018: {3356},  # Down-ramp peer authorizes transit Lumen
    }
    verdict = verify_aspa_path(norm, aspas)

    # min_up (3) + min_down (2) = 5 > 4 => Valid
    assert verdict == PathState.VALID