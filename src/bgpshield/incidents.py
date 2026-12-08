"""
src/bgpshield/incidents.py
Replay engine evaluating the leak detector and ASPA state machine
against curated historical BGP route leaks and hijacks.
"""

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import yaml

from bgpshield.detect.leaks import LinkRel, detect_valley_free_leak
from bgpshield.paths import normalize_as_path
from bgpshield.validate.aspa import PathState, verify_aspa_path

logger = logging.getLogger(__name__)

CURATED_INCIDENTS: List[Dict[str, Any]] = [
    {
        "id": "INC-2019-DQE",
        "name": "DQE / Allegheny / Verizon Leak",
        "date": "2019-06-24",
        "leaker_asn": 33154,
        "victim_asn": 13335,
        "sample_leaked_path": [701, 33154, 396531, 13335],  # Receiver-first wire format
        "expected_leak": True,
        "collector_visible": True,
        "testable": True,
    },
    {
        "id": "INC-2018-MAINONE",
        "name": "MainOne / Google Leak",
        "date": "2018-11-12",
        "leaker_asn": 37282,
        "victim_asn": 15169,
        "sample_leaked_path": [4809, 37282, 15169],  # Receiver-first wire format
        "expected_leak": True,
        "collector_visible": True,
        "testable": True,
    },
    {
        "id": "INC-2014-INDOSAT",
        "name": "Indosat Global Route Hijack/Leak",
        "date": "2014-04-02",
        "leaker_asn": 4761,
        "victim_asn": 15169,
        "sample_leaked_path": [3356, 4761, 15169],
        "expected_leak": True,
        "collector_visible": True,
        "testable": False,
    },
    {
        "id": "INC-2017-ROSTELECOM",
        "name": "Rostelecom Financial Leak",
        "date": "2017-04-26",
        "leaker_asn": 12389,
        "victim_asn": 26415,
        "sample_leaked_path": [1299, 12389, 26415],
        "expected_leak": True,
        "collector_visible": True,
        "testable": False,
    },
    {
        "id": "INC-2020-VODAFONE",
        "name": "Vodafone Idea Indian Sub-prefix Leak",
        "date": "2021-04-16",
        "leaker_asn": 55410,
        "victim_asn": 9498,
        "sample_leaked_path": [3356, 55410, 9498],
        "expected_leak": True,
        "collector_visible": False,
        "testable": False,
    },
    {
        "id": "INC-2015-TELEKOM-MY",
        "name": "Telekom Malaysia Global Leak",
        "date": "2015-06-12",
        "leaker_asn": 4788,
        "victim_asn": 3356,
        "sample_leaked_path": [3356, 4788, 7018],
        "expected_leak": True,
        "collector_visible": False,
        "testable": False,
    },
    {
        "id": "INC-2022-ROSTELECOM",
        "name": "Rostelecom Large-scale Prefix Divert",
        "date": "2022-01-07",
        "leaker_asn": 12389,
        "victim_asn": 13335,
        "sample_leaked_path": [1299, 12389, 13335],
        "expected_leak": True,
        "collector_visible": False,
        "testable": False,
    },
]


def load_incidents_config(config_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Loads curated incidents from YAML if present, falling back to embedded defaults."""
    if config_path and Path(config_path).exists():
        with open(config_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
            if isinstance(data, list):
                return data
            if isinstance(data, dict) and "incidents" in data:
                return data["incidents"]
    return CURATED_INCIDENTS


def replay_single_incident(
    incident: Dict[str, Any],
    rel_map: Dict[Tuple[int, int], LinkRel],
    aspa_dict: Optional[Dict[int, Set[int]]] = None,
) -> Dict[str, Any]:
    """
    Replays a single incident:
    1. Normalizes wire path to origin-first.
    2. Runs Gao-Rexford valley-free leak detection.
    3. Runs ASPA validation if attestation sets are supplied.
    """
    raw_wire_path = incident["sample_leaked_path"]
    norm_path, is_invalid_set = normalize_as_path(raw_wire_path)

    if is_invalid_set:
        return {
            "id": incident["id"],
            "detected_as_leak": True,
            "leak_reason": "as_set_invalidation",
            "aspa_state": "Invalid",
            "correct_detection": incident["expected_leak"],
        }

    # Gao-Rexford leak detection
    is_leak, leak_asn, reason = detect_valley_free_leak(norm_path, rel_map)

    # ASPA path evaluation
    aspa_state = PathState.UNKNOWN
    if aspa_dict is not None:
        aspa_state = verify_aspa_path(norm_path, aspa_dict)

    correct = is_leak == incident["expected_leak"]

    return {
        "id": incident["id"],
        "name": incident["name"],
        "normalized_path": norm_path,
        "detected_as_leak": is_leak,
        "leak_asn": leak_asn,
        "leak_reason": reason,
        "aspa_state": aspa_state.value,
        "correct_detection": correct,
        "collector_visible": incident.get("collector_visible", False),
        "testable": incident.get("testable", False),
    }


def replay_all_incidents(
    incidents: List[Dict[str, Any]],
    rel_map: Dict[Tuple[int, int], LinkRel],
    aspa_dict: Optional[Dict[int, Set[int]]] = None,
    export_json_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Executes replay across all curated incidents and summarizes detector performance.
    """
    results: List[Dict[str, Any]] = []
    total = len(incidents)
    visible_count = 0
    testable_count = 0
    detected_count = 0
    detected_all = 0
    true_positives_all = 0

    for inc in incidents:
        res = replay_single_incident(inc, rel_map, aspa_dict)
        results.append(res)

        if res["detected_as_leak"]:
            detected_all += 1
            if inc.get("expected_leak"):
                true_positives_all += 1

        if inc.get("collector_visible", False):
            visible_count += 1
        if inc.get("testable", False):
            testable_count += 1
            if res["detected_as_leak"]:
                detected_count += 1

    precision_pct = round((true_positives_all / detected_all * 100.0) if detected_all > 0 else 0.0, 2)

    summary = {
        "total_curated_incidents": total,
        "visible_to_public_collectors": visible_count,
        "testable_denominator": testable_count,
        "detected_testable_incidents": detected_count,
        "recall_on_testable": round((detected_count / testable_count * 100.0) if testable_count > 0 else 0.0, 2),
        "sampled_leak_precision_pct": precision_pct,
        "limitation_note": (
            f"Incident replay recall rests on an empirical denominator of {testable_count} testable historical events; "
            "it represents an exact count rather than a general statistical estimate."
        ),
        "incidents": results,
    }

    if export_json_path:
        export_json_path = Path(export_json_path)
        export_json_path.parent.mkdir(parents=True, exist_ok=True)
        with open(export_json_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
        logger.info("Exported incident replay results to %s", export_json_path)

    return summary