"""
src/bgpshield/ingest/meta.py
Ingestion engine for CAIDA AS-Relationships, AS-Rank cones, and RIR delegated stats.
Enforces anti-circular topology sourcing (month M-1 relative to BGP snapshot).
"""

import bz2
import gzip
import logging
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import pyarrow as pa
import pyarrow.parquet as pq


from collections import defaultdict, deque
from bgpshield.net import download_file

logger = logging.getLogger(__name__)

CAIDA_AS_REL_BASE = "https://publicdata.caida.org/datasets/as-relationships/serial-2/{ym}01.as-rel2.txt.bz2"
CAIDA_AS_RANK_BASE = "https://publicdata.caida.org/datasets/as-rank"
RIR_STATS_URL = "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"
RIR_STATS_URLS = {
    "afrinic": "https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
    "apnic": "https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-extended-latest",
    "arin": "https://ftp.ripe.net/pub/stats/arin/delegated-arin-extended-latest",
    "lacnic": "https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
    "ripencc": "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
}

REL_SCHEMA = pa.schema([
    ("month", pa.string()),
    ("as1", pa.int64()),
    ("as2", pa.int64()),
    ("rel_type", pa.int8()),  # -1: customer-to-provider, 0: peer-to-peer
])

META_SCHEMA = pa.schema([
    ("asn", pa.int64()),
    ("country", pa.string()),
    ("customer_cone_size", pa.int64()),
    ("rank", pa.int64()),
])


def compute_customer_cones(rel_records: List[Dict[str, Any]]) -> Tuple[Dict[int, int], Dict[int, int]]:
    """
    Computes exact recursive customer cone sizes and 1-based global ranks
    from CAIDA p2c edges (rel_type == -1: as1 is provider of as2).
    """
    customers_of: Dict[int, List[int]] = defaultdict(list)
    all_asns: set[int] = set()

    for r in rel_records:
        u, v, rel = r["as1"], r["as2"], r["rel_type"]
        all_asns.add(u)
        all_asns.add(v)
        if rel == -1:
            customers_of[u].append(v)

    cone_sizes: Dict[int, int] = {}
    for asn in all_asns:
        visited = {asn}
        queue = deque(customers_of.get(asn, []))
        while queue:
            curr = queue.popleft()
            if curr not in visited:
                visited.add(curr)
                queue.extend(customers_of.get(curr, []))
        # Customer cone includes self + all recursive downstream customers
        cone_sizes[asn] = len(visited)

    # Sort descending by customer cone size (tie-break ascending by ASN)
    sorted_asns = sorted(all_asns, key=lambda a: (-cone_sizes[a], a))
    ranks = {asn: idx + 1 for idx, asn in enumerate(sorted_asns)}
    return cone_sizes, ranks


def get_previous_month(month_str: str) -> str:
    """
    Given 'YYYY-MM', returns the anti-circular preceding month 'YYYY-MM' (Month M-1).
    """
    year, month = map(int, month_str.split("-"))
    if month == 1:
        return f"{year - 1:04d}-12"
    return f"{year:04d}-{month - 1:02d}"


def parse_caida_as_rel(raw_content: str, month_str: str) -> List[Dict[str, Any]]:
    """
    Parses CAIDA serial-2 relationships.
    Format: <asn1>|<asn2>|<rel_type> where rel_type: -1 (as1 is provider of as2), 0 (p2p)
    """
    records: List[Dict[str, Any]] = []
    for line in raw_content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) >= 3:
            try:
                as1 = int(parts[0])
                as2 = int(parts[1])
                rel_type = int(parts[2])
                records.append({
                    "month": month_str,
                    "as1": as1,
                    "as2": as2,
                    "rel_type": rel_type,
                })
            except ValueError:
                continue
    return records


def parse_rir_delegated_stats(raw_content: str) -> Dict[int, str]:
    """
    Parses RIR delegated stats to extract ASN -> Country of registration.
    Format: registry|cc|type|start|value|date|status|...
    """
    asn_country: Dict[int, str] = {}
    for line in raw_content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) >= 7 and parts[2] == "asn":
            cc = parts[1].upper()
            try:
                start_asn = int(parts[3])
                count = int(parts[4])
                for asn in range(start_asn, start_asn + count):
                    asn_country[asn] = cc
            except ValueError:
                continue
    return asn_country


def compute_customer_cones(
    rel_records: List[Dict[str, Any]],
) -> Tuple[Dict[int, int], Dict[int, int]]:
    """
    Computes CAIDA-style transitive customer cone sizes and global ranks
    from parsed CAIDA serial-2 relationships (`rel_type == -1`: as1 -> as2).
    Uses iterative Tarjan SCC condensation + bitmask propagation so cycles
    in inferred graphs are handled safely in O(V + E) graph traversals.
    """
    adj: Dict[int, List[int]] = {}
    nodes: Set[int] = set()
    for rec in rel_records:
        as1 = rec["as1"]
        as2 = rec["as2"]
        nodes.add(as1)
        nodes.add(as2)
        if rec["rel_type"] == -1:
            adj.setdefault(as1, []).append(as2)

    if not nodes:
        return {}, {}

    idx = 0
    indices: Dict[int, int] = {}
    lowlink: Dict[int, int] = {}
    stack: List[int] = []
    on_stack: Set[int] = set()
    sccs: List[List[int]] = []
    node_to_scc: Dict[int, int] = {}

    for start in nodes:
        if start in indices:
            continue
        call_stack: List[Tuple[int, Any, bool]] = [(start, iter(adj.get(start, ())), True)]
        while call_stack:
            v, it, entering = call_stack[-1]
            if entering:
                indices[v] = lowlink[v] = idx
                idx += 1
                stack.append(v)
                on_stack.add(v)
                call_stack[-1] = (v, it, False)
            try:
                w = next(it)
                if w not in indices:
                    call_stack.append((w, iter(adj.get(w, ())), True))
                elif w in on_stack and indices[w] < lowlink[v]:
                    lowlink[v] = indices[w]
            except StopIteration:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    scc_id = len(sccs)
                    comp: List[int] = []
                    while True:
                        w = stack.pop()
                        on_stack.remove(w)
                        node_to_scc[w] = scc_id
                        comp.append(w)
                        if w == v:
                            break
                    sccs.append(comp)

    node_bit = {n: (1 << i) for i, n in enumerate(nodes)}
    scc_mask = [0] * len(sccs)
    for scc_id, comp in enumerate(sccs):
        mask = 0
        for u in comp:
            mask |= node_bit[u]
            for w in adj.get(u, ()):
                ws = node_to_scc[w]
                if ws != scc_id:
                    mask |= scc_mask[ws]
        scc_mask[scc_id] = mask

    cones = {u: scc_mask[node_to_scc[u]].bit_count() for u in nodes}
    ordered = sorted(cones.keys(), key=lambda a: (-cones[a], a))
    ranks = {asn: pos for pos, asn in enumerate(ordered, start=1)}
    return cones, ranks


def ingest_meta(
    snapshot_month: str,
    data_dir: Path,
    raw_cache_dir: Path,
    skip_asrank: bool = False,
    force: bool = False,
) -> Tuple[Path, Path]:
    """
    Enforces anti-circular rule: fetches topology from snapshot_month - 1.
    Saves tables into data/as_rel/ and data/as_meta/.
    """
    data_dir = Path(data_dir)
    target_rel_month = get_previous_month(snapshot_month)

    rel_output = data_dir / "as_rel" / f"month={target_rel_month}" / "relationships.parquet"
    meta_output = data_dir / "as_meta" / f"month={target_rel_month}" / "metadata.parquet"

    if rel_output.exists() and meta_output.exists() and not force:
        logger.info("Topology tables already exist for month %s", target_rel_month)
        return rel_output, meta_output

    rel_output.parent.mkdir(parents=True, exist_ok=True)
    meta_output.parent.mkdir(parents=True, exist_ok=True)

    # Ingest CAIDA Relationships
    ym_compact = target_rel_month.replace("-", "")
    rel_filename = f"{ym_compact}01.as-rel2.txt.bz2"
    rel_url = CAIDA_AS_REL_BASE.format(ym=ym_compact)
    cached_rel = raw_cache_dir / rel_filename

    download_file(rel_url, cached_rel, force=force)
    with bz2.open(cached_rel, "rt", encoding="utf-8", errors="ignore") as f:
        rel_content = f.read()

    rel_records = parse_caida_as_rel(rel_content, target_rel_month)
    rel_table = pa.Table.from_pylist(rel_records, schema=REL_SCHEMA)
    pq.write_table(rel_table, rel_output, compression="snappy")

    # Ingest RIR Country Delegated Stats across all 5 RIRs (falling back to cached files if offline)
    asn_to_country: Dict[int, str] = {}
    legacy_rir = raw_cache_dir / f"rir_delegated_{target_rel_month}.txt"
    for rir_name, rir_url in RIR_STATS_URLS.items():
        cached_rir = raw_cache_dir / f"rir_delegated_{target_rel_month}_{rir_name}.txt"
        if rir_name == "ripencc" and not cached_rir.exists() and legacy_rir.exists() and not force:
            cached_rir = legacy_rir
        try:
            download_file(rir_url, cached_rir, force=force)
            with open(cached_rir, "r", encoding="utf-8", errors="ignore") as f:
                asn_to_country.update(parse_rir_delegated_stats(f.read()))
        except RuntimeError as exc:
            logger.warning("Skipping RIR %s delegated stats (%s)", rir_name, exc)

    cone_sizes, ranks = compute_customer_cones(rel_records)
    all_meta_asns = sorted(set(asn_to_country.keys()) | set(cone_sizes.keys()))

    meta_records = [
        {
            "asn": asn,
            "country": asn_to_country.get(asn, "ZZ"),
            "customer_cone_size": cone_sizes.get(asn, 0),
            "rank": ranks.get(asn, 0),
        }
        for asn in all_meta_asns
    ]
    meta_table = pa.Table.from_pylist(meta_records, schema=META_SCHEMA)
    pq.write_table(meta_table, meta_output, compression="snappy")

    logger.info("Ingested %d relations and %d AS metadata entries", len(rel_records), len(meta_records))
    return rel_output, meta_output