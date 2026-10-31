"""
src/bgpshield/analysis/regional.py
Computes RQ4 (Topological Inversion Paradox) metrics:
- Customer Cone vs. ASPA adoption correlation (Spearman's rho).
- Country-level transit backbone analysis (e.g., India / IN).
- Regional Internet Registry (RIR) adoption breakdowns.
"""

import json
import logging
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import pyarrow.parquet as pq

from bgpshield.ingest.meta import get_previous_month
from bgpshield.ingest.rpki import load_aspa_dict

logger = logging.getLogger(__name__)


def compute_spearmans_rho(x: List[float], y: List[float]) -> float:
    """
    Computes Spearman's rank correlation coefficient between two continuous/binary variables.
    Handles tied ranks via standard fractional averaging.
    """
    n = len(x)
    if n < 2:
        return 0.0

    def rankdata(a: List[float]) -> List[float]:
        indexed = sorted(enumerate(a), key=lambda item: item[1])
        ranks = [0.0] * n
        i = 0
        while i < n:
            j = i
            while j + 1 < n and indexed[j + 1][1] == indexed[j][1]:
                j += 1
            avg_rank = (i + j + 2) / 2.0  # 1-based indexing average
            for k in range(i, j + 1):
                ranks[indexed[k][0]] = avg_rank
            i = j + 1
        return ranks

    rx = rankdata(x)
    ry = rankdata(y)

    mean_rx = sum(rx) / n
    mean_ry = sum(ry) / n

    numerator = sum((rx[i] - mean_rx) * (ry[i] - mean_ry) for i in range(n))
    denom_x = math.sqrt(sum((rx[i] - mean_rx) ** 2 for i in range(n)))
    denom_y = math.sqrt(sum((ry[i] - mean_ry) ** 2 for i in range(n)))

    if denom_x == 0 or denom_y == 0:
        return 0.0

    return round(numerator / (denom_x * denom_y), 4)


def analyze_country_transit(
    country_code: str,
    as_meta_table_path: Path,
    aspa_dict: Dict[int, Set[int]],
    top_n: int = 15,
) -> Dict[str, Any]:
    """
    Extracts national transit providers ranked by Customer Cone size
    and verifies their ASPA publishing status.
    """
    tbl = pq.read_table(as_meta_table_path)
    pydict = tbl.to_pydict()

    asns = pydict["asn"]
    countries = pydict["country"]
    cones = pydict["customer_cone_size"]
    ranks = pydict["rank"]

    country_networks: List[Dict[str, Any]] = []
    cc_target = country_code.upper()

    all_cones: List[float] = []
    all_adoptions: List[float] = []

    for asn, cc, cone, rank in zip(asns, countries, cones, ranks):
        has_aspa = asn in aspa_dict and bool(aspa_dict[asn])
        all_cones.append(float(cone))
        all_adoptions.append(1.0 if has_aspa else 0.0)

        if cc == cc_target:
            country_networks.append({
                "asn": asn,
                "customer_cone_size": cone,
                "global_rank": rank,
                "has_aspa_record": has_aspa,
                "authorized_providers": sorted(list(aspa_dict[asn])) if has_aspa else [],
            })

    # Sort descending by customer cone size
    country_networks.sort(key=lambda x: x["customer_cone_size"], reverse=True)
    top_networks = country_networks[:top_n]

    top_count = len(top_networks)
    top_adopters = sum(1 for net in top_networks if net["has_aspa_record"])

    # Compute correlation across all networks
    rho = compute_spearmans_rho(all_cones, all_adoptions)

    return {
        "country": cc_target,
        "total_country_networks": len(country_networks),
        "spearmans_rho_cone_vs_adoption": rho,
        "top_transit_evaluated": top_count,
        "top_transit_adopters": top_adopters,
        "top_transit_networks": top_networks,
    }


def analyze_regional(
    date_str: str,
    data_dir: Path,
    country: str = "IN",
    top_n: int = 15,
    export_json_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Main driver for RQ4: evaluates topological inversion, country transit hierarchy,
    and anti-circular M-1 metadata.
    """
    data_dir = Path(data_dir)
    snapshot_month = date_str[:7]
    prev_month = get_previous_month(snapshot_month)

    aspas_path = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"
    meta_path = data_dir / "as_meta" / f"month={prev_month}" / "metadata.parquet"

    if not aspas_path.exists():
        raise FileNotFoundError(f"ASPA records missing: {aspas_path}")
    if not meta_path.exists():
        raise FileNotFoundError(f"AS metadata missing for month {prev_month}: {meta_path}")

    logger.info("Evaluating regional metrics for %s using month %s metadata...", country, prev_month)
    aspa_dict = load_aspa_dict(aspas_path)

    results = analyze_country_transit(country, meta_path, aspa_dict, top_n=top_n)
    results["date"] = date_str
    results["anti_circular_metadata_month"] = prev_month

    if export_json_path:
        export_json_path = Path(export_json_path)
        export_json_path.parent.mkdir(parents=True, exist_ok=True)
        with open(export_json_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        logger.info("Exported regional metrics to %s", export_json_path)

    return results