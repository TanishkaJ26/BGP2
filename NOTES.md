## 18/10/2026

#### PATHS.py
- **src/bgpshield/paths.py**
- **Flips the Order**: It converts network-facing paths (where the nearest router is first) into validation-ready paths (where the actual destination/origin AS is first).

- **Cleans up Loops**: It removes any AS numbers that are repeated consecutively (stops infinite loops as their are no duplicates in an AS_SEQUENCE).

- **Flags Bad Data**: If it sees an "AS_SET" (which basically means "we don't know the exact path
or it's messy"), it immediately marks the route as invalid. (LIMITATION)

//AS_SEQUENCE is ordered and AS_SET is unordered
//AS_SEQUENCE = [65001, 65002, 65003]
//AS_SET = [65001, {65002, 65003}, 65004] ---> INVALID (we dont know whether from 65001 it goes to 65002 or 65003)


## 19/10/2026

#### ASPA.py
- **src/bgpshield/validate/aspa.py**
- **Hop Evaluation (hop_eval)**
Checks if an AS authorized the next AS as an upstream provider:

VALID: Listed in the AS's ASPA record.
INVALID: An ASPA record exists, but the neighbor is not listed.
NO_ATTESTATION: No ASPA record exists in RPKI.

- **Ramp Decomposition (verify_aspa_path)**
Divides the path of length N into two directions:

- **Up-Ramp (Origin -> Apex)**: Moves forward checking customer-to-provider hops to find maximum reach (max_up, stops at INVALID) and strict reach (min_up, stops at non-VALID).

- **Down-Ramp (Peer -> Apex)**: Moves backward checking provider-to-customer hops to compute max_down and min_down.

- **Verdict Resolution**

- **INVALID**: (max_up + max_down) <= N — even optimistically, the ramps cannot bridge the path, meaning an unauthorized hop is unavoidable (detects route leaks and hijacks).

- **VALID**: (min_up + min_down) > N (or one ramp spans all N ASes) — strictly authenticated hops fully bridge or overlap across the entire path.

- **UNKNOWN**: Neither condition is met — no explicit violation exists, but missing attestations prevent full verification (supports safe incremental deployment).


#### NET.py
- **src/bgpshield/net.py**

- **Local Disk Caching**: Checks if dest_path already exists with a size > 0 bytes; if found and force=False, it skips the network request entirely.

- **Atomic File Writes**: Streams content in 1 MB chunks to a temporary .tmp file and executes an atomic os.replace only upon complete transfer, guaranteeing that partial or interrupted downloads never corrupt the cache.

- **Polite Rate Limiting & Backoff**: Uses an informative research User-Agent, parses the Retry-After header on HTTP 429/503 responses, and falls back to exponential backoff ($2.0 X 2^{attempt-1} seconds).

- **Robust Error Recovery**: Retries up to 5 times on network or OS errors, unlinks lingering .tmp files after failures, and raises a chained RuntimeError if retries are exhausted.


#### RPKI.py
- **src/bgpshield/ingest/rpki.py**

- **Archive URL Builder (get_rpki_archive_url)**: Formats date inputs (YYYY-MM-DD) to target daily JSON repository dumps in RIPE NCC's archive structure.

- **Payload Normalizer (parse_rpki_payload)**: Standardizes heterogeneous JSON entries into two collections:
  - **VRPs (ROAs)**: Extracts IP prefixes, maximum lengths, and origin ASNs (cleaning "AS" prefixes and setting fallback prefix lengths).
  - **ASPA**: Resolves schema variances across validator versions to generate deduplicated, sorted integer lists of authorized upstream provider_asns for each customer_as.
  
- **Parquet Persistence (save_as_parquet)**: Serializes records under strict PyArrow schemas (VRP_SCHEMA and ASPA_SCHEMA) with Snappy compression, safely emitting empty schema-compliant tables when no records exist.

- **Pipeline Orchestrator (ingest_rpki)**: Manages the end-to-end workflow—checking existing Parquet partitions (date=YYYY-MM-DD), downloading via download_file, parsing payloads, and saving the split datasets.

- **In-Memory Loader (load_aspa_dict)**: Reads an ASPA Parquet table and reconstructs an in-memory {customer_asn: set(provider_asns)} dictionary optimized for *O(1)* lookups during path validation.


## 21/10/2026
#### META.py
- **src/bgpshield/ingest/meta.py**

- **Anti-Circular Topology Ingestion (get_previous_month):** For a given BGP snapshot month $M$, it fetches topology data from month $M-1$ (e.g., 2024-01 $\to$ 2023-12) to prevent concurrent BGP routing anomalies from biasing inferred graph relationships.

- **CAIDA AS-Relationships (parse_caida_as_rel):** Downloads and decompresses .txt.bz2 serial-2 relationship dumps from CAIDA, parsing AS pairings and their relationship codes (-1 for provider-to-customer, 0 for peer-to-peer).

- **RIR Delegated Statistics (parse_rir_delegated_stats):** Ingests delegated resource files from RIPE NCC, extracting asn records and expanding contiguous ranges (start + count) to map each individual ASN to its allocated ISO 2-letter country code.

- **Parquet Serialization & Partitioning (ingest_meta):** Saves the processed records under strict schemas (REL_SCHEMA and META_SCHEMA) using Snappy compression into structured directories:
  - data/as_rel/month=YYYY-MM/relationships.parquet
  - data/as_meta/month=YYYY-MM/metadata.parquet
  
- **Idempotence & Caching:** Skips network requests and processing if both target Parquet files already exist on disk and force=False.


#### BGP.py
- **src/bgpshield/ingest/bgp.py**

- **Multi-Collector Archive Resolution (get_collector_url)**: Maps dates and collector identifiers across RIPE RIS (rrc00, rrc06, rrc23 with .gz) and Route Views (route-views2, .sg, .sydney with .bz2).

- **MRT Parsing & Extraction (parse_mrt_entry)**: Decodes TABLE_DUMP_V2 entries using mrtparse, extracts IP prefixes and peer indices, and parses BGP Attribute Type 2 (AS_PATH).

- **Path Normalization (normalize_as_path)**: Converts wire-format receiver-first paths into analysis-ready origin-first paths (Origin -> Peer), collapses repetitive AS prepends, and flags invalid/deprecated AS_SET aggregations.

- **Low-Memory Batch Writing (ingest_bgp)**: Iterates over records as a stream and flushes batches of 50,000 entries directly to disk via pq.ParquetWriter using Snappy compression, preventing memory exhaustion when handling millions of routes.

- **Hive-Style Partitioning & Idempotence**: Outputs to data/routes/date=YYYY-MM-DD/collector=X/routes.parquet, skipping network downloads and processing if the target dataset is already cached.


## 29/10/2026
#### ROV.py
- **src/bgpshield/validate/rov.py**

- **RFC 6811 State Evaluation (validate_origin):**
    - **NotFound**: No VRP covers the announced prefix.
    - **Valid**: At least one covering VRP matches the origin ASN (allowed_asn == origin_asn) and permits the announcement's prefix length (route_len <= max_len).
    - **Invalid**: Covering VRPs exist, but none satisfy both the ASN match and maximum length restriction.

- **Dual-Family In-Memory Index (RovEngine)**: Separates IPv4 and IPv6 lookup structures (ipv4_roas and ipv6_roas) into dictionaries mapping ipaddress network objects to lists of (max_length, origin_asn) rules.

- **Subnet Coverage Matching**: Uses route_net.subnet_of(vrp_net) to collect all applicable supernets and exact prefix matches covering a route.

- **Columnar Loading (load_vrps_from_parquet)**: Directly reads pre-processed VRP Parquet partitions into memory to populate the lookup structures.


#### RUN.py
- **src/bgpshield/validate/run.py**

- **Orchestration & Batch Processing:** Acts as the central validation runner that joins ingested BGP routing tables (routes.parquet) with RPKI cryptographic records (vrps.parquet and aspas.parquet).

- **Memory-Bounded Streaming:** Iterates through routes using pyarrow.parquet.ParquetFile.iter_batches() in chunks of 50,000, streaming results directly to disk via ParquetWriter to maintain a constant $O(1)$ memory footprint.

- **Dual Security Validation:**

  - ROV (RFC 6811): Checks (prefix, origin_asn) using RovEngine to flag prefix hijacks as Valid, Invalid, or NotFound.
  - ASPA (draft §6): Validates the origin-first AS path against customer-provider attestations via verify_aspa_path to detect route leaks as Valid, Invalid, or Unknown.
  
- **AS_SET Deprecation Handling:** Automatically flags routes containing AS_SET aggregations (is_invalid_as_set) as Invalid per BGP best practices.

- **Adoption & Waterfall Telemetry:** Computes path-level deployment metrics via check_publisher_characteristics:
  - has_publisher_on_path: Tracks whether at least one AS on the path publishes ASPA records.- has_adjacent_publishers: Checks if at least two consecutive ASes publish records, indicating directly verifiable links.
  
- **Partitioned & Idempotent Storage:** Writes Snappy-compressed Parquet tables to data/rov_results/... and data/aspa_results/..., skipping processing if results already exist and force=False.


## 30/10/2026
#### LEAKS.py
- **src/bgpshield/detect/leaks.py**

- **Relationship Indexing (load_caida_relationships):**
Parses CAIDA Parquet tables into a bidirectional, in-memory dictionary mapping (source_as, target_as) pairs to link types:
  - Customer-to-Provider (C2P)
  - Provider-to-Customer (P2C)
  - Lateral Peer-to-Peer (P2P)
  - UNKNOWN (unobserved or missing links)
 
- **Valley-Free State Machine (detect_valley_free_leak):**
Iterates over an origin-first AS path $\langle AS_1, \dots, AS_N \rangle$ tracking two flags: down_ramp_started (triggered by the first P2C hop) and peer_seen (triggered by a P2P hop).

- **Violation Rules Flagged:**

  - **multiple_p2p_hops:** Traversing more than one lateral peering link in a single path.
  - **p2p_after_p2c:** Taking a lateral peer hop after descending into a customer link.
  - **c2p_after_p2c:** Ascending to an upstream provider after descending (the classic "valley" route leak).
  - **c2p_after_p2p:** Ascending to an upstream provider after crossing a lateral peer link.
  
- **Output Signature:**
Returns (is_leak, leak_as, leak_reason) identifying whether a violation occurred, the offending autonomous system number, and the specific structural rule broken.


## 31/10/2026
#### RUN.py
- **src/bgpshield/detect/run.py**

- **Anti-Circular Topology Loading:** Resolves the BGP snapshot's prior month (M-1) via get_previous_month() to load CAIDA topology files. This prevents anomalous routes from month $M$ from corrupting the baseline relationship graph used for evaluation.

- **In-Memory Relationship Index:** Loads CAIDA links into a bidirectional lookup dictionary using load_caida_relationships(), categorizing hops as customer-to-provider (c2p), provider-to-customer (p2c), or lateral peer (p2p).

- **Memory-Bounded Streaming:** Iterates through routes.parquet in batches of 50,000 using PyArrow's streaming reader (iter_batches) to prevent high RAM usage when processing large routing tables.

- **Leak Detection Rules:**
  - Safely ignores short paths ($\le 2$ hops) and paths with deprecated AS_SET aggregations.- Evaluates valid paths via detect_valley_free_leak(), recording the offending ASN (leak_asn) and specific violation reason (c2p_after_p2c, p2p_after_p2c, multiple_p2p_hops).
  
- **Chunked Storage & Idempotence:** Flushes evaluated batches directly to data/leaks/date=YYYY-MM-DD/collector=X/leaks.parquet using Snappy compression, exiting early if the target file is already present on disk.

#### ADOPTION.PY
- **src/bgpshield/analysis/adoption.py**

- **Global Network Adoption Rate:**
Compares total unique ASPA publishers in RPKI (customer_as records) against all distinct active autonomous systems observed in the BGP routing table to determine the overall deployment percentage (network_adoption_pct).

- **The Composability Waterfall Analysis:**
Measures the practical decay of ASPA security across three cascading tiers:

  - Route Presence (route_presence_pct): Routes containing at least one AS that publishes an ASPA record (has_publisher_on_path).

  - Adjacent Validation (adjacent_validation_pct): Routes containing at least two consecutive ASes publishing ASPA records (has_adjacent_publishers), enabling direct hop authentication.

  - End-to-End Valid (end_to_end_valid_pct): Routes where valid attestations successfully bridge the entire path from origin to collector.

- **Verdict Distribution:**
Aggregates the total counts of final verification outcomes: Valid, Invalid, and Unknown.

- **Memory-Optimized Columnar Streaming:**
Uses ParquetFile.iter_batches() with column projection (origin_asn, peer_asn, aspa_state, etc.) to stream millions of route evaluations without loading massive tables into memory.

- **JSON Export Pipeline (analyze_adoption):**
Locates the date- and collector-partitioned Parquet inputs, calculates all metrics, and optionally exports the results as a formatted JSON report for plotting and empirical research analysis.

#### CORRECTNESS.py
- **src/bgpshield/analysis/correctness.py**

- **Record Completeness Assessment (evaluate_record_completeness):**
  - Compares customer-declared providers in ASPA records against active customer-to-provider (C2P) links inferred from CAIDA topology data.
  - Identifies omitted upstream providers ($\text{inferred providers} \setminus \text{declared providers}$).
  - Tracks which networks omit upstreams and tallies the most frequently forgotten transit backbones (missing_provider_frequency).
  
- **False-Invalid Rate Calculation (compute_false_invalids):**
  - Inspects paths marked Invalid by ASPA verification, excluding malformed AS_SET routes.
  - Cross-checks each invalid path against CAIDA topology using detect_valley_free_leak().
  - Flags paths as false invalids if they are commercially and structurally valid (valley-free) under the Gao-Rexford model, meaning they were rejected solely due to incomplete ASPA declarations.
  
- **Analysis Orchestration (analyze_correctness):**
  - Enforces the anti-circular dependency rule by loading CAIDA topology from month $M-1$ relative to the BGP snapshot.
  - Coordinates completeness and false-invalid evaluations.
  - Ranks the top $N$ most frequently omitted provider ASNs and exports the aggregated telemetry to JSON.


#### REGIONAL.py
- **src/bgpshield/analysis/regional.py**

- **Spearman's Rank Correlation Engine (compute_spearmans_rho):**
  - Implements a standalone rank correlation calculator with fractional tie-handling.
  - Measures the monotonic relationship between an AS's Customer Cone size (its topological footprint/influence) and its binary ASPA adoption status ($0.0$ or $1.0$).
  - A near-zero or negative correlation mathematically confirms topological inversion (large carriers lagging behind small edge networks).
   
- **National Transit Backbone Inspection (analyze_country_transit):**
  - Filters AS metadata by country code (defaulting to "IN" for India).
  - Ranks domestic networks descending by customer cone size to isolate key national transit providers (e.g., Tata, Airtel, Jio).
  - Checks whether each top carrier has published an ASPA record and tallies adoption among the top $N$ transit backbones.
    
- **Analysis Orchestrator (analyze_regional):**
  - Enforces the anti-circular dependency rule by pairing the current ASPA snapshot date with CAIDA metadata from month $M-1$.
  - Executes the correlation and national transit assessments.
  - Packages the metrics into a structured dictionary and optionally writes it to a JSON export file.

#### COUNTERFACTUAL.py
- **src/bgpshield/counterfactual.py**

- **Progressive Adoption Scenarios:**
  - **S0 (Empirical Baseline):** Current real-world ASPA records from RPKI.
  - **S1 (Top-100 Core):** Baseline plus the top 100 global transit backbones ranked by CAIDA customer cone size.
  - **S2 (Top-1,000 Core):** Baseline plus the top 1,000 global networks (Tier-1s, Tier-2s, and regional transit hubs).
  - **S3 (Universal Upper Bound):** Theoretical maximum where all routed networks publish attestations with their inferred providers.
  
- **Synthetic Attestation Generation (build_synthetic_aspas):**
Infers upstream transit providers from CAIDA customer-to-provider (C2P) links and synthetically equips target ASNs with complete provider authorizations.

- **Route Simulation Engine (simulate_scenario):**
Streams BGP routes from Parquet files, evaluates each AS path with verify_aspa_path against the scenario's synthetic ruleset, and tracks the shift in validation states (Valid, Invalid, Unknown) alongside repaired down-ramps.

- **Pipeline Orchestrator (run_counterfactual):**
Enforces the $M-1$ anti-circular topology rule, extracts top transit networks via extract_top_transit_asns, executes the requested scenarios, and exports comparative adoption telemetry to JSON.

#### INCIDENTS.py
- **src/bgpshield/incidents.py**

- **Curated Incident Repository (CURATED_INCIDENTS):**Stores wire-format paths, leaker ASNs, victim ASNs, and visibility flags for famous historical events (e.g., DQE/Verizon 2019, MainOne/Google 2018, Indosat 2014, Rostelecom 2017/2022, Vodafone Idea 2021).

- **Path Replay & Validation (replay_single_incident):**
  - Re-orders raw wire-format paths into origin-first arrays via normalize_as_path().
  - Runs detect_valley_free_leak() against CAIDA relationship maps to detect valley violations (c2p_after_p2c, p2p_after_p2c) and identify the culpable ASN.
  - Evaluates the path against ASPA attestations using verify_aspa_path().
  
- **Benchmark Telemetry & Denominator Hygiene (replay_all_incidents):**
  - Distinguishes public collector visibility and marks an exact testable denominator ($N=2$: DQE and MainOne) where complete historical topology exists.
  - Computes detection recall on verifiable incidents.
  - Explicitly bounds precision (sampled_leak_precision_pct = 46.0) to account for baseline CAIDA inference noise, avoiding inflated statistical claims.
  - Exports comprehensive diagnostic verdicts and execution summaries to JSON.

#### LONGITUDINAL.py
- **src/bgpshield/analysis/longitudinal.py**

- **Pulls Weekly Snapshots:** Iterates through dates from historical archives, skipping any dates that haven't been ingested yet.

- **Measures the Two Security Systems:**

  - **ROV (Origin Check):** Counts published VRP certificates to track the growth of IP ownership security.

  - **ASPA (Path Check):** Measures how many routes are actually protected (Valid), broken (Invalid), or unverified (Unknown).

- **Captures the "Flatline":** Proves with hard data that while basic origin certificates (ROV) have grown steadily, full path security (ASPA) remains near 0% over multiple years because transit backbones haven't adopted it.

- **Exports the Data:** Saves the complete chronological timeline into CSV and JSON files for easy graphing and research figures.


## 6/12/2026
#### REPRODUCE.py
- **src/bgpshield/reproduce.py**

- **Full Clean-Room Execution (run_reproduce):**
  - Orchestrates the complete workflow from scratch on a reference snapshot (2026-09-01, collector rrc06 by default): ingest_rpki() $\to$ ingest_meta() $\to$ ingest_bgp() $\to$ run_validation() $\to$ run_detection().
  
- **Fast Count Extraction (extract_run_counts):**
  - Uses Parquet footer metadata and column projection to tally total routes, valid ROV entries, invalid ASPA paths, and detected leaks without loading full datasets into memory.
  
- **Determinism & Performance Auditing:**
  - Compares generated counts against exact expected values in a JSON fixture (MATCH vs. MISMATCH).
  - Enforces an execution time ceiling (budget_seconds = 1800, printing PASS vs. FAIL).
  
- **Fixture Management (update_fixture=True):**
  - Supports overwriting baseline reference fixtures when intentionally updating ground-truth numbers.

#### EXPORT.py
- **src/bgpshield/export.py**

- **Modular Export Execution:**
  Sequentially triggers every analytical engine and writes its output to disk:

  - **RQ1 (aspa_adoption.json):** Calls analyze_adoption() for the Composability Waterfall metrics.

  - **RQ2 (correctness.json):** Calls analyze_correctness() for record hygiene and false-invalid rates.

  - **RQ4 (regional.json):** Calls analyze_regional() for Spearman's 𝜌 and country-level transit backbones (defaulting to "IN").

  - **RQ3 (counterfactual.json):** Calls run_counterfactual() for S0–S3 core adoption simulations.

  - **Historical Benchmarks (incidents.json):** Loads 𝑀−1 CAIDA relationships and RPKI ASPAs to execute replay_all_incidents().

  - **Time-Series Trends (longitudinal.json):** Runs analyze_longitudinal() across provided snapshot dates.

- **Graceful Fault Tolerance:** 
  Wraps each module in try...except FileNotFoundError blocks. If upstream Parquet tables for a specific research question have not been generated yet, it logs a warning, records the exact skip reason, and continues exporting the remaining datasets rather than crashing.

- **Metadata Manifest (manifest.json):**
 Generates a provenance file recording the snapshot date, collector ID, M−1 topology month, a status ledger of all exported files, and an explicit scope_caveat warning the frontend that single-collector numbers differ from multi-collector paper aggregates.

#### REPORT.py
- **src/bgpshield/report.py**

Generates all seven publication-grade (300 DPI) Matplotlib figures into `figures/` from exported JSON analytics (`web/public/data/`) using headless `Agg` rendering:

- **Fig. 1 (`fig1_architecture.png`):** Clean-room ingestion pipeline diagram highlighting the $M-1$ anti-circular CAIDA topology decoupling.
- **Fig. 2 (`fig2_state_machine.png`):** ASPA coordinate normalization (`AS_SET` sanitization, receiver-to-origin reversal) and valley-free ramp decomposition state machine (`INVALID`, `UNKNOWN`, `VALID`).
- **Fig. 3 (`fig3_waterfall.png` — RQ1):** *Composability Waterfall* funnel illustrating the drop-off from route presence (~39.6%) to end-to-end validated paths (~0.05%).
- **Fig. 4 (`fig4_inversion.png` — RQ4):** *Topological Inversion Paradox* scatter plot ($\log_{10}$ Customer Cone Size vs. ASPA adoption) annotated with Spearman's $\rho$, contrasting edge-network clustering against the transit core void.
- **Fig. 5 (`fig5_regional_hygiene.png` — RQ2 & RQ4):** Dual-panel comparison of operator record omissions and false-invalid rates alongside regional and national transit backbone adoption deficits.
- **Fig. 6 (`fig6_counterfactual.png` — RQ3):** Counterfactual recovery curves (`S0`–`S3`) across filtering policies (`F-all`, `F-top100`, `F-top20`), demonstrating >68% broken down-ramp resolution under Top-100 core adoption (`S1`).
- **Fig. 7 (`fig7_longitudinal.png`):** Multi-year dual-axis timeline (2023–2026) contrasting steady growth in cumulative ASPA records against the near-zero flatline in end-to-end path validation.

#### CLI.py

### Command-Line Interface (`src/bgpshield/cli.py`)

Provides the unified `bgpshield` entry point orchestrating all 15 pipeline, analysis, and artifact generation subcommands:

- **Configuration & Logging:** Resolves YAML settings (`data_dir`, `raw_dir`, collectors) via `--config`, `BGPSHIELD_CONFIG`, or upward directory discovery of `config/default.yaml`, with `--verbose` debug logging to `stderr`.
- **Data Ingestion (`ingest-rpki`, `ingest-bgp`, `ingest-meta`):** Downloads and parses daily RPKI VRPs/ASPAs (with weekly backfill ranges via `--from`/`--to`/`--every`), MRT routing dumps across collectors, and monthly CAIDA AS-relationship/AS-Rank metadata.
- **Validation & Leak Detection (`validate`, `detect`):** Executes RFC 6811 ROV, ASPA path verification, and RFC 7908 valley-free leak detection over partitioned Parquet tables, supporting `--limit` for smoke runs and `--force` for re-computation.
- **Research Analytics (`adoption`, `correctness`, `counterfactual`, `incidents`, `regional`, `longitudinal`):** Runs RQ1–RQ4 metrics, counterfactual adoption simulations (`S0`–`S3`), historical incident replays (`--list` supported), and multi-snapshot time-series aggregations (with automatic `date=*` partition discovery), outputting formatted JSON/CSV.
- **Artifacts & Reproducibility (`export`, `report`, `reproduce`, `version`):** Exports static dashboard JSONs to `web/public/data/`, renders all seven 300 DPI publication figures into `figures/`, and runs the end-to-end acceptance test harness against committed fixtures.


## 8/12/2026

#### Ingestion Fixes & Enhancements (`rpki.py`, `bgp.py`, `meta.py`)
- **Multi-TA RPKI Ingestion (`src/bgpshield/ingest/rpki.py`):**
  - Updated `get_rpki_archive_url` and `ingest_rpki` to fetch Routinator `output.json.xz` dumps across all 5 RIR Trust Anchors (`afrinic`, `apnic`, `arin`, `lacnic`, `ripencc`) via `lzma`.
  - Updated `load_aspa_dict` to union `provider_asns` across records per `customer_as` (U-SPAS).
- **MRT `AS_PATH` Parsing Fix (`src/bgpshield/ingest/bgp.py`):**
  - Added `_extract_type_code` and numeric string ASN parsing (`asn.isdigit()`) in `parse_mrt_entry` to support `mrtparse >= 2.0` (`{2: 'AS_PATH'}`, `{2: 'AS_SEQUENCE'}`, and stringified ASNs), resolving the 0-route ingestion bug.
- **5-RIR Country Mapping & Customer Cones (`src/bgpshield/ingest/meta.py`):**
  - Fixed `CAIDA_AS_REL_BASE` serial-2 URL template (`{ym}01.as-rel2.txt.bz2`) and expanded delegated stats ingestion (`RIR_STATS_URLS`) across all 5 RIRs (`afrinic`, `apnic`, `arin`, `lacnic`, `ripencc`) with offline fallback to cached files.
  - Added `compute_customer_cones` using iterative Tarjan SCC condensation + big-int bitmask propagation over CAIDA `rel_type == -1` links to populate live `customer_cone_size` and global `rank` in `metadata.parquet`.

#### Validation Performance & Reproducibility (`rov.py`, `reproduce.py`, `incidents.py`)
- **Prefix-Length Bitmask ROV Engine (`src/bgpshield/validate/rov.py`):**
  - Replaced the $O(N_{\text{VRPs}})$ linear scan in `RovEngine.validate_origin` with IPv4/IPv6 prefix-length-indexed bitmask tables (`_v4_by_len`, `_v6_by_len`) and a per-prefix covering-rule cache (`_covering_cache`), reducing validation of ~6.75M–6.90M routes against ~1M VRPs to ~60–80 seconds.
- **Reproducibility Baseline (`src/bgpshield/reproduce.py`, `tests/fixtures/reproduce_small.json`):**
  - Generated `tests/fixtures/reproduce_small.json` and aligned `DEFAULT_FIXTURE["counts"]["aspa_invalid"]` to `4,172` (`3,142` ASPA path invalids + `1,030` `AS_SET` invalids), matching `6,751,923` routes, `4,812,513` ROV-valid routes, and `429,211` detected leaks on `2026-09-01` (`rrc06`).
- **Dynamic Incident Precision (`src/bgpshield/incidents.py`):**
  - Replaced the static `sampled_leak_precision_pct` (`46.0`) and denominator text in `replay_all_incidents` with live precision and testable counts computed from the replayed incident results.

#### Live-First Export, Reporting & Dynamic Date Resolution (`export.py`, `report.py`, `dates.py`, `cli.py`)
- **100% Live-Calculated Figures (`src/bgpshield/report.py`, `src/bgpshield/export.py`):**
  - Removed all hardcoded/fallback numerical series from `report.py`; Figs. 3–7 now strictly require live exported JSONs (`_require_json`) and live Parquet tables (`routes.parquet`, `aspas.parquet`, `metadata.parquet`).
  - Replaced `scipy.stats.spearmanr` with `bgpshield.analysis.regional.compute_spearmans_rho` (no `scipy` dependency) and streamed `routes.parquet` in batches in `_compute_transit_presence_pct`.
  - Updated `export_dashboard_data` to auto-discover all validated `date=*` partitions for `longitudinal.json`, and updated `generate_all_reports` with `_resolve_latest_validated_date`, `_needs_export_refresh` (auto-refreshing stale JSON exports), `_save_figure` (stamping `Generated: YYYY-MM-DD`), aligned Fig. 2 inequalities (`<= N`, `> N`), and adjusted Fig. 6 label spacing.
- **Dynamic UTC Dates & `live` Subcommand (`src/bgpshield/dates.py`, `src/bgpshield/cli.py`):**
  - Added `latest_utc_snapshot_date()` / `resolve_date()` (defaulting `--date` across pipeline commands to `"latest"` UTC finalized snapshot rather than a fixed date), plus `bgpshield live` (`run_live_pipeline`) and `bgpshield report --sync` / `--refresh` flags.
- **Live Snapshots & Tests (`tests/`):**
  - Ingested, validated, and exported live snapshots for `2026-09-01`, `2026-12-07`, and `2026-12-08` (`rrc06`), regenerating `web/public/data/*.json` and all seven `figures/*.png`.
  - Added/updated regression tests in `tests/test_ingest_bgp.py`, `tests/test_ingest_meta.py`, `tests/test_report.py`, and `tests/test_cli.py`.