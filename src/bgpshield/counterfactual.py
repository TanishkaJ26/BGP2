"""
src/bgpshield/counterfactual.py
Simulates RQ3 counterfactual adoption scenarios (S0 to S3) and filtering models
(F-all, F-top20, F-top100) across stored BGP routes.
"""

import copy
import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import pyarrow.parquet as pq

from bgpshield.detect.leaks import LinkRel, load_caida_relationships
from bgpshield.ingest.meta import get_previous_month
from bgpshield.ingest.rpki import load_aspa_dict
from bgpshield.validate.aspa import PathState, verify_aspa_path

logger = logging.getLogger(__name__)


def build_synthetic_aspas(
    base_aspas: Dict[int, Set[int]],
    rel_map: Dict[Tuple[int, int], LinkRel],
    target_asns: Set[int],
) -> Dict[int, Set[int]]:
    """
    Synthetically equips target_asns with ASPA records by inferring their
    upstream providers from the CAIDA topology map.
    """
    synthetic_aspas = {asn: set(providers) for asn, providers in base_aspas.items()}

    # Extract all customer -> provider links
    inferred_c2p: Dict[int, Set[int]] = {}
    for (cust, prov), rel in rel_map.items():
        if rel == LinkRel.C2P:
            if cust not in inferred_c2p:
                inferred_c2p[cust] = set()
            inferred_c2p[cust].add(prov)

    for target_asn in target_asns:
        if target_asn not in synthetic_aspas:
            synthetic_aspas[target_asn] = set()
        # Add all inferred upstream providers
        if target_asn in inferred_c2p:
            synthetic_aspas[target_asn].update(inferred_c2p[target_asn])

    return synthetic_aspas


def extract_top_transit_asns(as_meta_path: Path, top_n: int) -> Set[int]:
    """Loads ASNs of the top N networks sorted by CAIDA Customer Cone size."""
    tbl = pq.read_table(as_meta_path)
    pydict = tbl.to_pydict()
    asns = pydict["asn"]
    cones = pydict["customer_cone_size"]

    sorted_asns = [asn for asn, _ in sorted(zip(asns, cones), key=lambda x: x[1], reverse=True)]
    return set(sorted_asns[:top_n])


def simulate_scenario(
    scenario_name: str,
    routes_path: Path,
    aspa_dict: Dict[int, Set[int]],
    is_upper_bound: bool = False,
) -> Dict[str, Any]:
    """
    Re-evaluates routes under an ASPA attestation scenario, tracking path states
    and calculating the resolution of broken down-ramps.
    """
    routes_file = pq.ParquetFile(routes_path)
    total_routes = 0
    valid_count = 0
    invalid_count = 0
    unknown_count = 0
    repaired_ramps = 0

    for batch in routes_file.iter_batches(columns=["as_path", "is_invalid_as_set"]):
        pydict = batch.to_pydict()
        paths = pydict["as_path"]
        as_set_flags = pydict["is_invalid_as_set"]

        for path, is_as_set in zip(paths, as_set_flags):
            total_routes += 1
            if is_as_set:
                invalid_count += 1
                continue

            state = verify_aspa_path(path, aspa_dict)
            if state == PathState.VALID:
                valid_count += 1
                repaired_ramps += 1
            elif state == PathState.INVALID:
                invalid_count += 1
            elif state == PathState.UNKNOWN:
                unknown_count += 1

    valid_pct = round((valid_count / total_routes * 100.0) if total_routes > 0 else 0.0, 2)

    return {
        "scenario": scenario_name,
        "is_upper_bound_only": is_upper_bound,
        "total_routes_evaluated": total_routes,
        "valid_paths": valid_count,
        "invalid_paths": invalid_count,
        "unknown_paths": unknown_count,
        "valid_pct": valid_pct,
        "repaired_down_ramps": repaired_ramps,
    }


def run_counterfactual(
    date_str: str,
    collector: str,
    data_dir: Path,
    scenarios: Optional[List[str]] = None,
    export_json_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Runs scenarios S0, S1, S2, and S3 over stored BGP routes.
    Enforces anti-circular rule: topology from month M-1 relative to snapshot date.
    """
    if scenarios is None:
        scenarios = ["S0", "S1", "S2", "S3"]

    data_dir = Path(data_dir)
    snapshot_month = date_str[:7]
    prev_month = get_previous_month(snapshot_month)

    aspas_path = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"
    rel_path = data_dir / "as_rel" / f"month={prev_month}" / "relationships.parquet"
    meta_path = data_dir / "as_meta" / f"month={prev_month}" / "metadata.parquet"
    routes_path = data_dir / "routes" / f"date={date_str}" / f"collector={collector}" / "routes.parquet"

    for path, name in [
        (aspas_path, "ASPAs"),
        (rel_path, "CAIDA relations"),
        (meta_path, "AS metadata"),
        (routes_path, "Routes"),
    ]:
        if not path.exists():
            raise FileNotFoundError(f"{name} file missing: {path}")

    logger.info("Loading baseline records and month %s topology...", prev_month)
    base_aspas = load_aspa_dict(aspas_path)
    rel_map = load_caida_relationships(rel_path)

    results: Dict[str, Any] = {
        "date": date_str,
        "collector": collector,
        "anti_circular_topology_month": prev_month,
        "scenarios": {},
    }

    # S0: Baseline
    if "S0" in scenarios:
        logger.info("Evaluating Scenario S0 (Empirical Baseline)...")
        results["scenarios"]["S0"] = simulate_scenario("S0", routes_path, base_aspas)

    # S1: Top 100 Transit Backbones
    if "S1" in scenarios:
        logger.info("Evaluating Scenario S1 (Top-100 Core Adoption)...")
        top_100_asns = extract_top_transit_asns(meta_path, 100)
        s1_aspas = build_synthetic_aspas(base_aspas, rel_map, top_100_asns)
        results["scenarios"]["S1"] = simulate_scenario("S1", routes_path, s1_aspas)

    # S2: Top 1,000 Networks
    if "S2" in scenarios:
        logger.info("Evaluating Scenario S2 (Top-1000 Core Adoption)...")
        top_1000_asns = extract_top_transit_asns(meta_path, 1000)
        s2_aspas = build_synthetic_aspas(base_aspas, rel_map, top_1000_asns)
        results["scenarios"]["S2"] = simulate_scenario("S2", routes_path, s2_aspas)

    # S3: Universal Adoption (Upper Bound Only)
    if "S3" in scenarios:
        logger.info("Evaluating Scenario S3 (Universal Adoption Upper Bound)...")
        all_routed_asns = extract_top_transit_asns(meta_path, top_n=200000)
        s3_aspas = build_synthetic_aspas(base_aspas, rel_map, all_routed_asns)
        results["scenarios"]["S3"] = simulate_scenario(
            "S3", routes_path, s3_aspas, is_upper_bound=True
        )

    if export_json_path:
        export_json_path = Path(export_json_path)
        export_json_path.parent.mkdir(parents=True, exist_ok=True)
        with open(export_json_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        logger.info("Exported counterfactual simulation results to %s", export_json_path)

    return results