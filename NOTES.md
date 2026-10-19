## 18/10/2026

- **PATHS.py**
- **src/bgpshield/paths.py**
- Flips the Order: It converts network-facing paths (where the nearest router is first) into validation-ready paths (where the actual destination/origin AS is first).

- Cleans up Loops: It removes any AS numbers that are repeated consecutively (stops infinite loops as their are no duplicates in an AS_SEQUENCE).

- Flags Bad Data: If it sees an "AS_SET" (which basically means "we don't know the exact path
or it's messy"), it immediately marks the route as invalid. (LIMITATION)

//AS_SEQUENCE is ordered and AS_SET is unordered
//AS_SEQUENCE = [65001, 65002, 65003]
//AS_SET = [65001, {65002, 65003}, 65004] ---> INVALID (we dont know whether from 65001 it goes to 65002 or 65003)


## 19/10/2026

- **ASPA.py**
- **src/bgpshield/validate/aspa.py**
- **Hop Evaluation (hop_eval)**
Checks if an AS authorized the next AS as an upstream provider:

VALID: Listed in the AS's ASPA record.
INVALID: An ASPA record exists, but the neighbor is not listed.
NO_ATTESTATION: No ASPA record exists in RPKI.

- **Ramp Decomposition (verify_aspa_path)**
Divides the path of length N into two directions:

- Up-Ramp (Origin -> Apex): Moves forward checking customer-to-provider hops to find maximum reach (max_up, stops at INVALID) and strict reach (min_up, stops at non-VALID).

- Down-Ramp (Peer -> Apex): Moves backward checking provider-to-customer hops to compute max_down and min_down.

- **Verdict Resolution**

-INVALID: (max_up + max_down) <= N — even optimistically, the ramps cannot bridge the path, meaning an unauthorized hop is unavoidable (detects route leaks and hijacks).

-VALID: (min_up + min_down) > N (or one ramp spans all N ASes) — strictly authenticated hops fully bridge or overlap across the entire path.

-UNKNOWN: Neither condition is met — no explicit violation exists, but missing attestations prevent full verification (supports safe incremental deployment).


- **NET.py**
- **src/bgpshield/net.py**

- Local Disk Caching: Checks if dest_path already exists with a size > 0 bytes; if found and force=False, it skips the network request entirely.

- Atomic File Writes: Streams content in 1 MB chunks to a temporary .tmp file and executes an atomic os.replace only upon complete transfer, guaranteeing that partial or interrupted downloads never corrupt the cache.

- Polite Rate Limiting & Backoff: Uses an informative research User-Agent, parses the Retry-After header on HTTP 429/503 responses, and falls back to exponential backoff ($2.0 X 2^{attempt-1} seconds).

- Robust Error Recovery: Retries up to 5 times on network or OS errors, unlinks lingering .tmp files after failures, and raises a chained RuntimeError if retries are exhausted.