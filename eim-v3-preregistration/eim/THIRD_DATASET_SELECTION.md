# Third-extractor dataset — selection record (PREREGISTRATION_v3 draft, rule 2.1)

Date: 2026-11-28. Written before any file of the selected dataset was downloaded or opened. Only survey tables,
dataset web pages, papers and tool documentation were read. To be hashed with v3.

## 1. Universe
* The 89 datasets of Goldschmidt & Chudá, "Network Intrusion Datasets: A Survey, Limitations, and Recommendations",
  Computers & Security 2025 (arXiv:2502.06688v3), as listed in `trends_analysis/trends.xlsx`, sheet "Datasets", of
  the official repository github.com/xGoldy/nid-datasets at commit 5857357248646dd011ea1c368c154f3e236965d2
  (2025-11-17).
* Plus the "Additional Datasets" and "Research Side-Effects" tables of `additional_datasets.md`, same commit.

## 2. Procedure
Because the tie-break is a total order (release year desc, then flow count desc, then name), the winner is the first
dataset in that order that meets (a)-(d). Datasets were therefore screened in tie-break order; each one that fails
is recorded with its reason until the first eligible one.

Mechanical pre-filter from the survey table: flow or per-record feature data (format "flows" / "nethost" / "other"
with a feature count) and >= 100,000 records. Packet-only and log-only datasets, and datasets with fewer than
100,000 records, cannot meet (a) or (c).

Clarification of (a), made before applying the rule: the draft excludes "Argus/Bro (UNSW-NB15)", while its own
dataset table names "NetFlow/nProbe or Zeek" as the intended kind of third extractor. Reading adopted: (a) excludes
CICFlowMeter in any build, Argus (UNSW-NB15's flow tool), and the two feature pipelines already used — UNSW-NB15's
combined Argus + Bro + custom features and CICIoT2023's DPKT windows. A Zeek connection log (the current name of
Bro, but a different output and feature set from UNSW-NB15's) or a NetFlow/IPFIX exporter counts as a different
extractor. Consequence, stated openly: under the stricter reading (no Zeek at all) the winner would change (the next
2023 candidate in order is Appraise H2020, 15.12 M flows, not checked further).

## 3. Screening in tie-break order
| # | Dataset (release year, records) | Result | Reason |
|---|---|---|---|
| 1 | CESNET-TimeSeries24 (2024) | excluded (a) | per-IP time-series aggregates over 10-min/1-h/1-day windows, not flow records; created by aggregating ipfixprobe IP flows (Koumar et al., Scientific Data 2025; Zenodo 13382427) |
| 2 | USB-IDS-TC (2025 paper, 2024 data; ~510,868 flows) | excluded (a) | produced with a revised CICFlowMeter (GintsEngelen fork) (Catillo et al., ICISSP 2025) |
| 3 | CREMEv2 (2023) | excluded (a) | network features produced with Argus (`installArgus.sh`, `make_subflow_dataset.sh` in github.com/nycu-hsl/CREMEv2, commit 70a7547) |
| 4 | CICIoT2023 (2023, 46.7 M records) | excluded (a) | already used (DPKT windows) |
| 5 | **UWF-ZeekData22 (2023, 18.56 M flows)** | **selected** | (a) Zeek connection logs (Security Onion 2); (b) per-field documentation: Zeek `Conn::Info` (docs.zeek.org) and Appendix Table A1 of Bagui et al., Data 8(1):18, 2023; (c) Parquet (full set) and CSV (subset); (d) public download at datasets.uwf.edu under CC BY 4.0 |

Not reached (lower in the order): Appraise H2020 (15.12 M), TII-SSRC-23 (8.7 M), Unraveled (6.86 M), FLNET2023,
AIT Log Dataset 2.0, I-Sec, ROSIDS23, OD-IDS2022 and all datasets released before 2023.

## 4. Input file (fixed now, data-blind)
The full UWF-ZeekData22 Parquet set is organised in weekly directories, one Parquet part per week. To keep the input
fixed and small without looking at contents, the input is the EARLIEST week:
`https://datasets.uwf.edu/data/UWF-ZeekData22/parquet/2021-12-12 - 2021-12-19/part-00000-7c2e9adb-5430-4792-a42b-10ff5bbd46e8-c000.snappy.parquet`
(25,872,433 bytes per the server listing). Stored at
`data/raw/UWF-ZeekData22/part-00000-7c2e9adb-5430-4792-a42b-10ff5bbd46e8-c000.snappy.parquet`, hashed into the v3
manifest before it is read. If its row count (from Parquet metadata) is below 100,000, the next weekly files are
added in date order until it is not; this is recorded as a deviation.

## 5. Features and units (from documentation only)
Whitelist (eim/mine.py `ZEEK_FEATURES`): duration (interval, s), orig_bytes and resp_bytes (payload bytes),
missed_bytes (bytes missed in content gaps), orig_pkts and resp_pkts (packet counts), orig_ip_bytes and
resp_ip_bytes (IP-level bytes), local_orig and local_resp (booleans). Identifiers (uid, id.*, community_id),
timestamps, ports, nominal fields (proto, service, conn_state, history, tunnel_parents) and MITRE labels are not
features. Units: `eim/v3/units.py` `_zeek`.

## 6. What V6 is judged against
Consistency of each global-basis rule with the Zeek `Conn::Info` documentation and the Zeek source of the
connection-size analyzer, judged before reading any other analysis of this dataset.

## 7. Pre-freeze file check (2026-11-28)
The file was downloaded by the team, copied to the path above, and its SHA-256 recorded in the manifest. Before the
freeze only its Parquet metadata was read: 428,724 rows (>= 100,000, so no further weeks are added) and the column
schema, which contains all ten whitelisted Zeek fields. No values were read.
