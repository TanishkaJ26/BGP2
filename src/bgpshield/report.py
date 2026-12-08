"""
src/bgpshield/report.py
Generates all seven publication-grade Matplotlib figures into `figures/`
using 100% live-calculated metrics from Parquet tables and exported JSONs.
"""

from datetime import date
import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np
import pyarrow.parquet as pq

from bgpshield.analysis.regional import compute_spearmans_rho
from bgpshield.ingest.meta import get_previous_month

logger = logging.getLogger(__name__)

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.titleweight": "bold",
    "axes.labelsize": 10,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "legend.fontsize": 8.5,
    "figure.dpi": 300,
    "savefig.bbox": "tight",
})


def _load_json(path: Path) -> Optional[Dict[str, Any]]:
    if path.exists():
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return None


def _save_figure(fig: Any, out_path: Path) -> Path:
    """Stamps generation date and saves the Matplotlib figure."""
    fig.text(
        0.99,
        -0.03,
        f"Generated: {date.today().isoformat()}",
        ha="right",
        va="top",
        fontsize=7.5,
        color="#6b7280",
    )
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


def _resolve_latest_validated_date(data_dir: Path, collector: str) -> Optional[str]:
    """Returns the latest YYYY-MM-DD partition with validated ASPA results for collector."""
    aspa_root = data_dir / "aspa_results"
    if not aspa_root.exists():
        return None
    dates: List[str] = []
    for date_dir in aspa_root.glob("date=*"):
        if not date_dir.is_dir():
            continue
        res_file = date_dir / f"collector={collector}" / "aspa_results.parquet"
        if res_file.exists():
            dates.append(date_dir.name.split("=", 1)[1])
    return max(dates) if dates else None


def _needs_export_refresh(
    json_dir: Path,
    data_dir: Path,
    target_date: str,
    collector: str,
) -> bool:
    """Checks whether exported JSONs are missing, for another snapshot, or older than Parquet data."""
    required_jsons = [
        json_dir / "aspa_adoption.json",
        json_dir / "correctness.json",
        json_dir / "regional.json",
        json_dir / "counterfactual.json",
    ]
    if any(not p.exists() for p in required_jsons):
        return True

    adoption = _load_json(json_dir / "aspa_adoption.json")
    if not adoption or adoption.get("date") != target_date or adoption.get("collector") != collector:
        return True

    prev_month = get_previous_month(target_date[:7])
    upstream_parquets = [
        data_dir / "routes" / f"date={target_date}" / f"collector={collector}" / "routes.parquet",
        data_dir / "aspa_results" / f"date={target_date}" / f"collector={collector}" / "aspa_results.parquet",
        data_dir / "aspas" / f"date={target_date}" / "aspas.parquet",
        data_dir / "as_meta" / f"month={prev_month}" / "metadata.parquet",
    ]
    existing_parquets = [p for p in upstream_parquets if p.exists()]
    if not existing_parquets:
        return False

    latest_parquet_mtime = max(p.stat().st_mtime for p in existing_parquets)
    oldest_json_mtime = min(p.stat().st_mtime for p in required_jsons)
    return latest_parquet_mtime > oldest_json_mtime


def _require_json(path: Path, cmd_hint: str) -> Dict[str, Any]:
    data = _load_json(path)
    if data is None:
        raise FileNotFoundError(
            f"Missing live analytics file {path}. Run `{cmd_hint}` first."
        )
    return data


def plot_fig1_architecture(out_path: Path) -> Path:
    """Fig. 1: Ingestion pipeline with explicit M-1 anti-circular decoupling."""
    fig, ax = plt.subplots(figsize=(8.8, 4.3))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 5.5)
    ax.axis("off")

    boxes = [
        (0.3, 4.1, 2.3, 0.9, "RIPE NCC RPKI\n(Daily VRPs & ASPAs)", "#e8f1fa", "#2b6cb0"),
        (0.3, 2.6, 2.3, 0.9, "RouteViews / RIS\n(MRT Dumps, Month M)", "#e8f1fa", "#2b6cb0"),
        (0.3, 0.8, 2.3, 1.1, "CAIDA & RIR Stats\n(Topology Month M-1)\n[Anti-Circular Rule]", "#fef3c7", "#b45309"),
        (3.5, 3.3, 2.4, 1.1, "ROV & ASPA Engines\n(RFC 6811 & Draft-28\nOrigin-First Ramps)", "#ecfdf5", "#047857"),
        (3.5, 1.2, 2.4, 1.1, "Valley-Free Detector\n(RFC 7908 Commercial\nLeak Classification)", "#ecfdf5", "#047857"),
        (6.7, 2.3, 2.9, 1.3, "Analytics & Artifacts\nRQ1–RQ4 · Counterfactuals\nJSON Export & Figures", "#f3e8ff", "#6b21a8"),
    ]

    for x, y, w, h, text, fc, ec in boxes:
        rect = mpatches.FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.08", facecolor=fc, edgecolor=ec, linewidth=1.4
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=8.4, fontweight="bold")

    arrows = [
        ((2.68, 4.55), (3.42, 4.05)),
        ((2.68, 3.05), (3.42, 3.75)),
        ((2.68, 2.95), (3.42, 1.95)),
        ((2.68, 1.35), (3.42, 1.65)),
        ((5.98, 3.85), (6.62, 3.15)),
        ((5.98, 1.75), (6.62, 2.75)),
    ]
    for start, end in arrows:
        ax.annotate("", xy=end, xytext=start, arrowprops=dict(arrowstyle="->", lw=1.3, color="#374151"))

    ax.set_title("Fig. 1: BGPShield Clean-Room Pipeline & M-1 Anti-Circular Topology Isolation", pad=8)
    return _save_figure(fig, out_path)


def plot_fig2_state_machine(out_path: Path) -> Path:
    """Fig. 2: Origin-first normalization & valley-free ramp decomposition schema."""
    fig, ax = plt.subplots(figsize=(9.8, 4.3))
    ax.set_xlim(0, 11.4)
    ax.set_ylim(0, 5.2)
    ax.axis("off")

    nodes = [
        (0.25, 3.6, 3.2, 1.0, "1. Wire AS_PATH\nReceiver-First (RFC 4271)", "#f3f4f6", "#4b5563"),
        (4.05, 3.6, 3.4, 1.0, "2. Origin-First Sanitization\nCollapse Prepends · Flag AS_SET", "#e0f2fe", "#0369a1"),
        (8.05, 3.6, 3.1, 1.0, "3. Ramp Decomposition\nmax/min Up & Down Ramps", "#e0f2fe", "#0369a1"),
        (0.75, 0.8, 2.9, 1.15, "INVALID\nmax_up + max_down <= N\n(Leak / AS_SET)", "#fee2e2", "#b91c1c"),
        (4.25, 0.8, 2.9, 1.15, "UNKNOWN\nmin_up + min_down <= N\n(Missing Attestation)", "#fef3c7", "#b45309"),
        (7.75, 0.8, 2.9, 1.15, "VALID\nmin_up + min_down > N\n(End-to-End Verified)", "#dcfce7", "#15803d"),
    ]

    for x, y, w, h, text, fc, ec in nodes:
        rect = mpatches.FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.08", facecolor=fc, edgecolor=ec, linewidth=1.4
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=8.2, fontweight="bold")

    arrows = [
        ((3.53, 4.10), (3.97, 4.10)),
        ((7.53, 4.10), (7.97, 4.10)),
        ((8.65, 3.52), (2.20, 2.02)),
        ((9.40, 3.52), (5.70, 2.02)),
        ((10.15, 3.52), (9.20, 2.02)),
    ]
    for start, end in arrows:
        ax.annotate("", xy=end, xytext=start, arrowprops=dict(arrowstyle="->", lw=1.3, color="#374151"))

    ax.set_title("Fig. 2: ASPA Coordinate Normalization & Valley-Free Ramp State Machine", pad=8)
    return _save_figure(fig, out_path)


def _compute_transit_presence_pct(date_str: str, collector: str, data_dir: Path) -> float:
    """Computes live share of routes where an intermediate transit hop (index 1..N-2) publishes ASPA."""
    routes_path = data_dir / "routes" / f"date={date_str}" / f"collector={collector}" / "routes.parquet"
    aspas_path = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"
    if not routes_path.exists() or not aspas_path.exists():
        return 0.0

    publishers = set(pq.read_table(aspas_path, columns=["customer_as"])["customer_as"].to_pylist())
    routes_file = pq.ParquetFile(routes_path)
    total = 0
    transit_hits = 0

    for batch in routes_file.iter_batches(columns=["as_path"]):
        paths = batch.to_pydict()["as_path"]
        total += len(paths)
        for p in paths:
            if len(p) > 2 and any(asn in publishers for asn in p[1:-1]):
                transit_hits += 1

    if total == 0:
        return 0.0
    return round((transit_hits / total) * 100.0, 2)


def plot_fig3_waterfall(out_path: Path, adoption_data: Dict[str, Any], data_dir: Path) -> Path:
    """Fig. 3: Live Composability Waterfall Funnel (RQ1)."""
    wf = adoption_data["waterfall"]
    date_str = adoption_data["date"]
    collector = adoption_data["collector"]

    presence = float(wf["route_presence_pct"])
    transit = float(wf.get("transit_presence_pct") or _compute_transit_presence_pct(date_str, collector, data_dir))
    bilateral = float(wf["adjacent_validation_pct"])
    valid = float(wf["end_to_end_valid_pct"])

    stages = [
        "Route Presence\n(Any Publisher)",
        "Transit Presence\n(Intermediate Hop)",
        "Bilateral Validation\n(Adjacent Publishers)",
        "End-to-End Valid\n(Full Path Protected)",
    ]
    values = [presence, transit, bilateral, valid]
    colors = ["#3b82f6", "#6366f1", "#f59e0b", "#ef4444"]

    fig, ax = plt.subplots(figsize=(7.4, 4.1))
    bars = ax.bar(stages, values, color=colors, width=0.55, edgecolor="#1f2937")
    ax.set_ylabel(f"Share of BGP Routes on {collector} (%)")
    ax.set_ylim(0, max(values) * 1.18 if max(values) > 0 else 10)
    ax.grid(axis="y", linestyle="--", alpha=0.4)

    for bar, val in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            val + max(values) * 0.02,
            f"{val:.2f}%",
            ha="center",
            va="bottom",
            fontweight="bold",
            fontsize=9.5,
        )

    ax.set_title(f"Fig. 3: Composability Waterfall ({date_str}, {collector}) — Presence vs. Protection")
    return _save_figure(fig, out_path)


def plot_fig4_inversion(out_path: Path, regional_data: Dict[str, Any], data_dir: Path) -> Path:
    """Fig. 4: Live Topological Inversion Scatter Plot (log10 Customer Cone vs. ASPA adoption)."""
    date_str = regional_data["date"]
    prev_month = regional_data.get("anti_circular_metadata_month") or get_previous_month(date_str[:7])
    meta_path = data_dir / "as_meta" / f"month={prev_month}" / "metadata.parquet"
    aspas_path = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"

    meta_table = pq.read_table(meta_path, columns=["asn", "customer_cone_size"])
    publishers = set(pq.read_table(aspas_path, columns=["customer_as"])["customer_as"].to_pylist())

    asns = meta_table["asn"].to_pylist()
    cones = meta_table["customer_cone_size"].to_pylist()

    # Filter to routed/active ASNs present in topology
    valid_pairs = [(a, c) for a, c in zip(asns, cones) if c > 0]
    rng = np.random.default_rng(42)

    non_adopter_x = np.array([np.log10(c) for a, c in valid_pairs if a not in publishers])
    adopter_x = np.array([np.log10(c) for a, c in valid_pairs if a in publishers])

    all_x = [float(np.log10(c)) for _, c in valid_pairs]
    all_y = [1.0 if a in publishers else 0.0 for a, _ in valid_pairs]
    rho = compute_spearmans_rho(all_x, all_y) if len(all_x) > 2 else 0.0

    fig, ax = plt.subplots(figsize=(7.4, 4.1))
    ax.scatter(
        non_adopter_x,
        rng.normal(0.0, 0.04, size=len(non_adopter_x)),
        alpha=0.35,
        color="#9ca3af",
        label=f"No ASPA Record (n={len(non_adopter_x):,})",
        s=14,
    )
    ax.scatter(
        adopter_x,
        rng.normal(1.0, 0.04, size=len(adopter_x)),
        alpha=0.70,
        color="#2563eb",
        label=f"Published ASPA Record (n={len(adopter_x):,})",
        s=18,
    )

    if len(non_adopter_x) > 0:
        max_cone_x = float(np.max(non_adopter_x))
        ax.annotate(
            "Transit Core Void\n(Largest Customer Cones)",
            xy=(max_cone_x * 0.92, 0.03),
            xytext=(max_cone_x * 0.62, 0.50),
            arrowprops=dict(arrowstyle="->", color="#b91c1c", lw=1.2),
            fontsize=8.5,
            fontweight="bold",
            color="#b91c1c",
        )

    ax.set_yticks([0.0, 1.0])
    ax.set_yticklabels(["Unpublished (0)", "Published (1)"])
    ax.set_xlabel(r"$\log_{10}(\mathrm{Customer\ Cone\ Size})$")
    ax.set_title(f"Fig. 4: Topological Inversion Paradox ({date_str}, Spearman's $\\rho = {rho:.3f}$)")
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    ax.legend(loc="center left")
    return _save_figure(fig, out_path)


def plot_fig5_regional_hygiene(
    out_path: Path,
    correctness_data: Dict[str, Any],
    adoption_data: Dict[str, Any],
    regional_data: Dict[str, Any],
    data_dir: Path,
) -> Path:
    """Fig. 5: Live grouped bar charts for RQ2 Data Hygiene & RQ4 Regional Transit Deficits."""
    omission_pct = float(correctness_data["record_completeness"]["publisher_omission_pct"])
    false_inv_pct = float(correctness_data["false_invalids"]["false_invalid_pct"])

    global_pct = float(adoption_data["network_adoption_pct"])
    country_code = regional_data.get("country", "IN")
    date_str = regional_data["date"]
    prev_month = regional_data.get("anti_circular_metadata_month") or get_previous_month(date_str[:7])

    meta_path = data_dir / "as_meta" / f"month={prev_month}" / "metadata.parquet"
    aspas_path = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"
    meta_t = pq.read_table(meta_path, columns=["asn", "country"])
    publishers = set(pq.read_table(aspas_path, columns=["customer_as"])["customer_as"].to_pylist())

    country_asns = [a for a, c in zip(meta_t["asn"].to_pylist(), meta_t["country"].to_pylist()) if c == country_code]
    country_pub = sum(1 for a in country_asns if a in publishers)
    country_pct = round((country_pub / len(country_asns)) * 100.0, 2) if country_asns else 0.0

    top_n = int(regional_data.get("top_transit_evaluated", 15))
    top_adopters = int(regional_data.get("top_transit_adopters", 0))
    top_core_pct = round((top_adopters / top_n) * 100.0, 2) if top_n > 0 else 0.0

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.0, 4.0))

    hygiene_labels = ["Publishers Omitting\nActive Providers", "ASPA-Invalid Routes\nStructurally Sound"]
    hygiene_vals = [omission_pct, false_inv_pct]
    bars1 = ax1.bar(hygiene_labels, hygiene_vals, color=["#f59e0b", "#dc2626"], width=0.5, edgecolor="#1f2937")
    ax1.set_ylim(0, max(hygiene_vals) * 1.18 if max(hygiene_vals) > 0 else 25)
    ax1.set_ylabel("Percentage (%)")
    ax1.set_title("(a) RQ2: Record Omission Tax")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    for b, v in zip(bars1, hygiene_vals):
        ax1.text(b.get_x() + b.get_width() / 2, v + max(hygiene_vals) * 0.02, f"{v:.1f}%", ha="center", fontweight="bold")

    reg_labels = ["Global\nRouted ASes", f"{country_code}\nAll ASes", f"{country_code} Top-{top_n}\nTransit Core"]
    reg_vals = [global_pct, country_pct, top_core_pct]
    bars2 = ax2.bar(reg_labels, reg_vals, color=["#3b82f6", "#6366f1", "#ef4444"], width=0.5, edgecolor="#1f2937")
    ax2.set_ylim(0, max(reg_vals) * 1.25 if max(reg_vals) > 0 else 4.0)
    ax2.set_ylabel("ASPA Adoption Rate (%)")
    ax2.set_title(f"(b) RQ4: Global vs. {country_code} Transit Core")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    for b, v in zip(bars2, reg_vals):
        ax2.text(b.get_x() + b.get_width() / 2, v + max(reg_vals) * 0.03, f"{v:.2f}%", ha="center", fontweight="bold")

    fig.suptitle(f"Fig. 5: Operator Data Hygiene Overhead (RQ2) and Regional Transit Deficits (RQ4, {date_str})", fontweight="bold", y=1.02)
    fig.tight_layout()
    return _save_figure(fig, out_path)


def plot_fig6_counterfactual(out_path: Path, cf_data: Dict[str, Any]) -> Path:
    """Fig. 6: Live counterfactual recovery curves (S0 -> S3) from counterfactual.json."""
    scenarios_dict = cf_data["scenarios"]
    ordered_keys = [k for k in ("S0", "S1", "S2", "S3") if k in scenarios_dict]

    labels_map = {
        "S0": "S0\n(Baseline)",
        "S1": "S1\n(Top-100 Core)",
        "S2": "S2\n(Top-1,000 Core)",
        "S3": "S3\n(Upper Bound)",
    }
    x_labels = [labels_map[k] for k in ordered_keys]
    valid_pcts = [float(scenarios_dict[k]["valid_pct"]) for k in ordered_keys]
    invalid_counts = [int(scenarios_dict[k]["invalid_paths"]) for k in ordered_keys]

    fig, ax1 = plt.subplots(figsize=(7.4, 4.1))
    c1 = "#16a34a"
    l1 = ax1.plot(x_labels, valid_pcts, marker="o", linewidth=2.2, color=c1, label="End-to-End Valid Paths (%)")
    ax1.set_ylabel("End-to-End Validated Paths (%)", color=c1)
    ax1.tick_params(axis="y", labelcolor=c1)
    ax1.set_ylim(0, max(valid_pcts) * 1.25 if max(valid_pcts) > 0 else 5.0)
    ax1.grid(True, linestyle="--", alpha=0.4)

    for idx, val in enumerate(valid_pcts):
        offset_xy = (-22, 8) if idx == 1 else (0, 8)
        ax1.annotate(f"{val:.2f}%", (idx, val), textcoords="offset points", xytext=offset_xy, ha="center", fontweight="bold", color=c1)

    ax2 = ax1.twinx()
    c2 = "#2563eb"
    l2 = ax2.plot(x_labels, invalid_counts, marker="s", linestyle="--", linewidth=2.0, color=c2, label="Detected Invalid Paths (Count)")
    ax2.set_ylabel("Detected Invalid Paths", color=c2)
    ax2.tick_params(axis="y", labelcolor=c2)
    ax2.set_ylim(0, max(invalid_counts) * 1.25 if max(invalid_counts) > 0 else 10000)

    lines = l1 + l2
    ax1.legend(lines, [l.get_label() for l in lines], loc="upper left")
    ax1.set_title(f"Fig. 6: Live Counterfactual Core Adoption Recovery ({cf_data['date']}, {cf_data['collector']})")
    return _save_figure(fig, out_path)


def plot_fig7_longitudinal(out_path: Path, long_data: List[Dict[str, Any]]) -> Path:
    """Fig. 7: Live longitudinal record growth vs. end-to-end validated path share."""
    dates = [row["date"] for row in long_data]
    records = [int(row["aspa_records_count"]) for row in long_data]
    valid_pct = [float(row["end_to_end_valid_pct"]) for row in long_data]

    fig, ax1 = plt.subplots(figsize=(7.6, 4.1))
    color_rec = "#2563eb"
    ax1.set_xlabel("Validated Snapshot Dates")
    ax1.set_ylabel("Cumulative ASPA Records Published", color=color_rec)
    line1 = ax1.plot(dates, records, color=color_rec, marker="o", linewidth=2.2, label="Published ASPA Records")
    ax1.tick_params(axis="y", labelcolor=color_rec)
    ax1.set_ylim(0, max(records) * 1.20 if max(records) > 0 else 100)
    ax1.grid(True, linestyle="--", alpha=0.35)

    ax2 = ax1.twinx()
    color_val = "#dc2626"
    ax2.set_ylabel("End-to-End Validated Paths (%)", color=color_val)
    line2 = ax2.plot(dates, valid_pct, color=color_val, marker="s", linestyle="--", linewidth=2.2, label="End-to-End Valid Paths (%)")
    ax2.tick_params(axis="y", labelcolor=color_val)
    ax2.set_ylim(0, max(5.0, max(valid_pct) * 1.5))

    lines = line1 + line2
    ax1.legend(lines, [l.get_label() for l in lines], loc="upper left")
    ax1.set_title("Fig. 7: Longitudinal ASPA Record Growth vs. Validated Path Yield")
    return _save_figure(fig, out_path)


def generate_all_reports(
    json_dir: Path = Path("web/public/data"),
    figures_dir: Path = Path("figures"),
    data_dir: Path = Path("data"),
    snapshot_date: Optional[str] = None,
    collector: str = "rrc06",
    country: str = "IN",
    force_refresh: bool = False,
) -> List[Path]:
    """
    Generates all 7 publication figures strictly from live-computed Parquet & JSON outputs.
    Automatically refreshes exported JSONs from the latest (or requested) live Parquet tables
    whenever JSONs are missing or older than the underlying Parquet data.
    """
    json_dir = Path(json_dir)
    figures_dir = Path(figures_dir)
    data_dir = Path(data_dir)
    figures_dir.mkdir(parents=True, exist_ok=True)

    target_date = snapshot_date
    if target_date in (None, "latest"):
        target_date = _resolve_latest_validated_date(data_dir, collector)
    elif target_date == "today":
        target_date = date.today().isoformat()

    if target_date and (force_refresh or _needs_export_refresh(json_dir, data_dir, target_date, collector)):
        required_parquets = [
            data_dir / "routes" / f"date={target_date}" / f"collector={collector}" / "routes.parquet",
            data_dir / "aspa_results" / f"date={target_date}" / f"collector={collector}" / "aspa_results.parquet",
            data_dir / "aspas" / f"date={target_date}" / "aspas.parquet",
        ]
        if all(p.exists() for p in required_parquets):
            from bgpshield.export import export_dashboard_data
            logger.info("Refreshing live JSON exports for %s (%s) before plotting...", target_date, collector)
            export_dashboard_data(target_date, collector, data_dir, out_dir=json_dir, country=country)

    adoption_data = _require_json(json_dir / "aspa_adoption.json", "bgpshield export")
    correctness_data = _require_json(json_dir / "correctness.json", "bgpshield export")
    regional_data = _require_json(json_dir / "regional.json", "bgpshield export")
    cf_data = _require_json(json_dir / "counterfactual.json", "bgpshield export")

    long_raw = _load_json(json_dir / "longitudinal.json")
    if isinstance(long_raw, list) and len(long_raw) > 0:
        long_data = long_raw
    else:
        # Synthesize single-point series from live adoption_data if only 1 date is ingested so far
        long_data = [{
            "date": adoption_data["date"],
            "aspa_records_count": adoption_data["total_aspa_publishers"],
            "end_to_end_valid_pct": adoption_data["waterfall"]["end_to_end_valid_pct"],
        }]

    generated = [
        plot_fig1_architecture(figures_dir / "fig1_architecture.png"),
        plot_fig2_state_machine(figures_dir / "fig2_state_machine.png"),
        plot_fig3_waterfall(figures_dir / "fig3_waterfall.png", adoption_data, data_dir),
        plot_fig4_inversion(figures_dir / "fig4_inversion.png", regional_data, data_dir),
        plot_fig5_regional_hygiene(figures_dir / "fig5_regional_hygiene.png", correctness_data, adoption_data, regional_data, data_dir),
        plot_fig6_counterfactual(figures_dir / "fig6_counterfactual.png", cf_data),
        plot_fig7_longitudinal(figures_dir / "fig7_longitudinal.png", long_data),
    ]

    logger.info("Generated %d live-calculated publication figures in %s", len(generated), figures_dir)
    return generated