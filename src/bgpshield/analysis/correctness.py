"""
src/bgpshield/analysis/correctness.py
Computes RQ2 (Data Hygiene, Missing Providers, and False-Invalid Inferences)
by cross-referencing ASPA declarations with CAIDA AS-Relationships.
"""

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import pyarrow.parquet as pq

from bgpshield.detect.leaks import LinkRel, detect_valley_free_leak, load_caida_relationships
from bgpshield.ingest.meta import get_previous_month
from bgpshield.ingest.rpki import load_aspa_dict

logger = logging.getLogger(__name__)


def evaluate_record_completeness(
    aspa_dict: Dict[int, Set[int]],
    rel_map: Dict[Tuple[int, int], LinkRel],
) -> Tuple[int, int, Dict[int, List[int]], Dict[int, int]]:
    """
    Cross-references customer declarations with CAIDA topology:
    - Finds publishers missing active providers inferred from CAIDA.
    - Counts how frequently transit backbones are omitted.
    """
    total_publishers = len(aspa_dict)
    publishers_with_omissions = 0
    missing_by_customer: Dict[int, List[int]] = {}
    missing_provider_frequency: Dict[int, int] = {}

    # Extract all inferred customer -> provider relationships from CAIDA
    inferred_c2p: Dict[int, Set[int]] = {}
    for (cust, prov), rel in rel_map.items():
        if rel == LinkRel.C2P:
            if cust not in inferred_c2p:
                inferred_c2p[cust] = set()
            inferred_c2p[cust].add(prov)

    # Check each publisher's declared set against inferred providers
    for customer, declared_providers in aspa_dict.items():
        if customer in inferred_c2p:
            active_providers = inferred_c2p[customer]
            missing_providers = active_providers - declared_providers
            if missing_providers:
                publishers_with_omissions += 1
                missing_by_customer[customer] = sorted(list(missing_providers))
                for prov in missing_providers:
                    missing_provider_frequency[prov] = (
                        missing_provider_frequency.get(prov, 0) + 1
                    )

    return (
        total_publishers,
        publishers_with_omissions,
        missing_by_customer,
        missing_provider_frequency,
    )


def compute_false_invalids(
    aspa_results_path: Path,
    routes_path: Path,
    rel_map: Dict[Tuple[int, int], LinkRel],
) -> Tuple[int, int, float]:
    """
    Inspects all paths marked ASPA-Invalid.
    Tests whether each Invalid path violates Gao-Rexford commercial logic.
    If a path is ASPA-Invalid but passes valley-free rules in CAIDA topology,
    it is a false invalidation caused by incomplete records.
    """
    results_file = pq.ParquetFile(aspa_results_path)
    routes_file = pq.ParquetFile(routes_path)

    total_aspa_invalids = 0
    false_invalids = 0

    # Stream both tables simultaneously in matching batches
    for r_batch, res_batch in zip(
        routes_file.iter_batches(columns=["as_path", "is_invalid_as_set"]),
        results_file.iter_batches(columns=["aspa_state"]),
    ):
        routes_dict = r_batch.to_pydict()
        results_dict = res_batch.to_pydict()

        paths = routes_dict["as_path"]
        is_as_set = routes_dict["is_invalid_as_set"]
        states = results_dict["aspa_state"]

        for path, as_set_flag, state in zip(paths, is_as_set, states):
            if state == "Invalid":
                total_aspa_invalids += 1
                # If invalid due to AS_SET, it is not a clean structural path
                if as_set_flag:
                    continue

                # Run Gao-Rexford valley-free check
                is_leak, _, _ = detect_valley_free_leak(path, rel_map)
                # If it does NOT violate valley-free rules, the path is structurally sound
                if not is_leak:
                    false_invalids += 1

    pct_false_invalid = (
        (false_invalids / total_aspa_invalids * 100.0) if total_aspa_invalids > 0 else 0.0
    )
    return total_aspa_invalids, false_invalids, round(pct_false_invalid, 2)


def analyze_correctness(
    date_str: str,
    collector: str,
    data_dir: Path,
    top_n: int = 20,
    export_json_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Main driver for RQ2: executes record completeness and false invalid analysis.
    Enforces anti-circular rule: topology from month M-1 relative to BGP snapshot date.
    """
    data_dir = Path(data_dir)
    snapshot_month = date_str[:7]
    prev_month = get_previous_month(snapshot_month)

    aspas_path = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"
    rel_path = data_dir / "as_rel" / f"month={prev_month}" / "relationships.parquet"
    aspa_results_path = (
        data_dir
        / "aspa_results"
        / f"date={date_str}"
        / f"collector={collector}"
        / "aspa_results.parquet"
    )
    routes_path = (
        data_dir
        / "routes"
        / f"date={date_str}"
        / f"collector={collector}"
        / "routes.parquet"
    )

    if not aspas_path.exists():
        raise FileNotFoundError(f"ASPA records missing: {aspas_path}")
    if not rel_path.exists():
        raise FileNotFoundError(f"CAIDA topology missing for month {prev_month}: {rel_path}")
    if not aspa_results_path.exists():
        raise FileNotFoundError(f"ASPA results missing: {aspa_results_path}")
    if not routes_path.exists():
        raise FileNotFoundError(f"Routes missing: {routes_path}")

    # 1. Load data
    logger.info("Loading attestations and month %s CAIDA relationships...", prev_month)
    aspa_dict = load_aspa_dict(aspas_path)
    rel_map = load_caida_relationships(rel_path)

    # 2. Check record completeness
    (
        total_pub,
        pub_omissions,
        missing_by_cust,
        provider_freq,
    ) = evaluate_record_completeness(aspa_dict, rel_map)

    omission_rate = (pub_omissions / total_pub * 100.0) if total_pub > 0 else 0.0

    # 3. Check false invalid rate
    logger.info("Evaluating false invalidations on collector %s...", collector)
    total_invalids, false_invalids, false_invalid_pct = compute_false_invalids(
        aspa_results_path, routes_path, rel_map
    )

    # Sort top omitted providers
    sorted_top_providers = sorted(
        [{"provider_asn": asn, "omitted_count": count} for asn, count in provider_freq.items()],
        key=lambda x: x["omitted_count"],
        reverse=True,
    )[:top_n]

    metrics = {
        "date": date_str,
        "collector": collector,
        "anti_circular_topology_month": prev_month,
        "record_completeness": {
            "total_publishers_evaluated": total_pub,
            "publishers_missing_providers": pub_omissions,
            "publisher_omission_pct": round(omission_rate, 2),
        },
        "false_invalids": {
            "total_aspa_invalids": total_invalids,
            "structurally_sound_invalids": false_invalids,
            "false_invalid_pct": false_invalid_pct,
        },
        "top_omitted_providers": sorted_top_providers,
    }

    if export_json_path:
        export_json_path = Path(export_json_path)
        export_json_path.parent.mkdir(parents=True, exist_ok=True)
        with open(export_json_path, "w", encoding="utf-8") as f:
            json.dump(metrics, f, indent=2)
        logger.info("Exported correctness metrics to %s", export_json_path)

    return metrics