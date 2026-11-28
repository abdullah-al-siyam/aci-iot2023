# Unit map review (PREREGISTRATION_v3 draft, 4.4 and open item 9)

Date: 2026-11-28. Reviewed against documentation only (no data values were inspected; header names were read to list
the features). Code: `eim/v3/units.py`. Rules: time (T) and bytes (B) are dimensions; packet, connection and event
counts are dimensionless; scale factors (us vs s, bits vs bytes, ms) are absorbed by fitted constants and are not
checked; offsets u ± k are allowed only on integer counts.

## Sources
* CICFlowMeter (ACI-IoT-2023, ASEADOS-SDN-IoT, CSE-CIC-IDS2018): feature list `FlowFeature.java` and computation
  `BasicFlow.java` (github.com/ahlashkari/CICFlowMeter; commit 50d668d for the 2018 build). Durations, IATs,
  Active/Idle in microseconds; rates per second (factor 1e6 in the code); lengths, header lengths and segment sizes
  in bytes; TCP window in bytes; flag fields documented as "number of times the flag was set".
* UNSW-NB15: `UNSW-NB15_features.csv` (Moustafa & Slay 2015): dur, tcprtt, synack, ackdat, sinpkt, dinpkt, sjit, djit
  are times; sbytes, dbytes, smean, dmean, response_body_len, swin, dwin bytes; sload, dload bits per second; spkts,
  dpkts, sloss, dloss, trans_depth and ct_* counts; is_* binary; sttl, dttl, stcpb, dtcpb dimensionless numbers;
  `rate` is not in the official 49-feature list (treated as 1/T, consistent with its use as a packet rate).
* CICIoT2023: feature table of Neto et al., Sensors 2023 (window statistics): Header_Length, Tot sum, Min, Max, AVG,
  Std, Tot size in bytes; Variance bytes²; IAT time; Rate 1/T; *_count and Number counts; *_flag_number, protocol
  indicators and Duration (TTL) dimensionless.
* UWF-ZeekData22: Zeek `Conn::Info` (docs.zeek.org): duration interval; *_bytes, *_ip_bytes, missed_bytes counts of
  bytes; *_pkts packet counts; local_orig/local_resp booleans.

## Stored (canonical) units for floor relations
No feature is rescaled in the pipeline; each is used in the unit the file stores it in, as documented above. A floor
relation is a claim about that stored unit only.

## Changes made in this review
1. Fwd/Bwd Packet/Bulk Avg: averages -> dimensionless, not integer counts (bwd was a count, fwd unknown).
2. Fwd/Bwd Bulk Rate Avg: bytes per time for both directions (fwd was unknown).
3. Fwd/Bwd PSH and URG Flags: integer counts, like the *_cnt flag fields (they were dimensionless non-counts), as
   the CICFlowMeter documentation defines them as numbers of packets.
4. UWF-ZeekData22 (Zeek) added.
Forward and backward features of the same kind now always carry the same unit.

## Remaining unknown units (relations using them are flagged `unit-unchecked`, not dropped)
UNSW-NB15 proto, service, state and CICIoT2023 Protocol Type are nominal codes; proto/service/state are strings and
never enter the miner.

## Full table (173 rows)
| Dataset | Feature | Dimension | Integer count (offsets allowed) |
|---|---|---|---|
| aci/aseados | ack_cnt | 1 | yes |
| aci/aseados | active_max | T (time) | no |
| aci/aseados | active_mean | T (time) | no |
| aci/aseados | active_min | T (time) | no |
| aci/aseados | active_std | T (time) | no |
| aci/aseados | bwd_blk_rate | B/T | no |
| aci/aseados | bwd_bytes | B (bytes) | no |
| aci/aseados | bwd_byts_blk | B (bytes) | no |
| aci/aseados | bwd_hdr_len | B (bytes) | no |
| aci/aseados | bwd_iat_max | T (time) | no |
| aci/aseados | bwd_iat_mean | T (time) | no |
| aci/aseados | bwd_iat_min | T (time) | no |
| aci/aseados | bwd_iat_std | T (time) | no |
| aci/aseados | bwd_iat_tot | T (time) | no |
| aci/aseados | bwd_len_max | B (bytes) | no |
| aci/aseados | bwd_len_mean | B (bytes) | no |
| aci/aseados | bwd_len_min | B (bytes) | no |
| aci/aseados | bwd_len_std | B (bytes) | no |
| aci/aseados | bwd_pkts | 1 | yes |
| aci/aseados | bwd_pkts_blk | 1 | no |
| aci/aseados | bwd_pkts_s | 1/T | no |
| aci/aseados | bwd_psh | 1 | yes |
| aci/aseados | bwd_seg_avg | B (bytes) | no |
| aci/aseados | cwr_cnt | 1 | yes |
| aci/aseados | down_up_ratio | 1 | no |
| aci/aseados | ece_cnt | 1 | yes |
| aci/aseados | fin_cnt | 1 | yes |
| aci/aseados | flow_byts_s | B/T | no |
| aci/aseados | flow_duration | T (time) | no |
| aci/aseados | flow_iat_max | T (time) | no |
| aci/aseados | flow_iat_mean | T (time) | no |
| aci/aseados | flow_iat_min | T (time) | no |
| aci/aseados | flow_iat_std | T (time) | no |
| aci/aseados | flow_pkts_s | 1/T | no |
| aci/aseados | fwd_act_data_pkts | 1 | yes |
| aci/aseados | fwd_bytes | B (bytes) | no |
| aci/aseados | fwd_hdr_len | B (bytes) | no |
| aci/aseados | fwd_iat_max | T (time) | no |
| aci/aseados | fwd_iat_mean | T (time) | no |
| aci/aseados | fwd_iat_min | T (time) | no |
| aci/aseados | fwd_iat_std | T (time) | no |
| aci/aseados | fwd_iat_tot | T (time) | no |
| aci/aseados | fwd_len_max | B (bytes) | no |
| aci/aseados | fwd_len_mean | B (bytes) | no |
| aci/aseados | fwd_len_min | B (bytes) | no |
| aci/aseados | fwd_len_std | B (bytes) | no |
| aci/aseados | fwd_pkts | 1 | yes |
| aci/aseados | fwd_pkts_s | 1/T | no |
| aci/aseados | fwd_psh | 1 | yes |
| aci/aseados | fwd_seg_avg | B (bytes) | no |
| aci/aseados | fwd_seg_min | B (bytes) | no |
| aci/aseados | fwd_urg | 1 | yes |
| aci/aseados | idle_max | T (time) | no |
| aci/aseados | idle_mean | T (time) | no |
| aci/aseados | idle_min | T (time) | no |
| aci/aseados | idle_std | T (time) | no |
| aci/aseados | init_bwd_win | B (bytes) | no |
| aci/aseados | init_fwd_win | B (bytes) | no |
| aci/aseados | pkt_len_max | B (bytes) | no |
| aci/aseados | pkt_len_mean | B (bytes) | no |
| aci/aseados | pkt_len_min | B (bytes) | no |
| aci/aseados | pkt_len_std | B (bytes) | no |
| aci/aseados | pkt_len_var | B² | no |
| aci/aseados | pkt_size_avg | B (bytes) | no |
| aci/aseados | psh_cnt | 1 | yes |
| aci/aseados | rst_cnt | 1 | yes |
| aci/aseados | subflow_bwd_byts | B (bytes) | no |
| aci/aseados | subflow_bwd_pkts | 1 | yes |
| aci/aseados | subflow_fwd_byts | B (bytes) | no |
| aci/aseados | subflow_fwd_pkts | 1 | yes |
| aci/aseados | syn_cnt | 1 | yes |
| aci/aseados | urg_cnt | 1 | yes |
| unsw | dur | T (time) | no |
| unsw | proto | unknown (flag `unit-unchecked`) | no |
| unsw | service | unknown (flag `unit-unchecked`) | no |
| unsw | state | unknown (flag `unit-unchecked`) | no |
| unsw | spkts | 1 | yes |
| unsw | dpkts | 1 | yes |
| unsw | sbytes | B (bytes) | no |
| unsw | dbytes | B (bytes) | no |
| unsw | rate | 1/T | no |
| unsw | sttl | 1 | no |
| unsw | dttl | 1 | no |
| unsw | sload | B/T | no |
| unsw | dload | B/T | no |
| unsw | sloss | 1 | yes |
| unsw | dloss | 1 | yes |
| unsw | sinpkt | T (time) | no |
| unsw | dinpkt | T (time) | no |
| unsw | sjit | T (time) | no |
| unsw | djit | T (time) | no |
| unsw | swin | B (bytes) | no |
| unsw | stcpb | 1 | no |
| unsw | dtcpb | 1 | no |
| unsw | dwin | B (bytes) | no |
| unsw | tcprtt | T (time) | no |
| unsw | synack | T (time) | no |
| unsw | ackdat | T (time) | no |
| unsw | smean | B (bytes) | no |
| unsw | dmean | B (bytes) | no |
| unsw | trans_depth | 1 | yes |
| unsw | response_body_len | B (bytes) | no |
| unsw | ct_srv_src | 1 | yes |
| unsw | ct_state_ttl | 1 | yes |
| unsw | ct_dst_ltm | 1 | yes |
| unsw | ct_src_dport_ltm | 1 | yes |
| unsw | ct_dst_sport_ltm | 1 | yes |
| unsw | ct_dst_src_ltm | 1 | yes |
| unsw | is_ftp_login | 1 | no |
| unsw | ct_ftp_cmd | 1 | yes |
| unsw | ct_flw_http_mthd | 1 | yes |
| unsw | ct_src_ltm | 1 | yes |
| unsw | ct_srv_dst | 1 | yes |
| unsw | is_sm_ips_ports | 1 | no |
| ciciot | header_length | B (bytes) | no |
| ciciot | protocol_type | unknown (flag `unit-unchecked`) | no |
| ciciot | time_to_live | 1 | no |
| ciciot | rate | 1/T | no |
| ciciot | fin_flag_number | 1 | no |
| ciciot | syn_flag_number | 1 | no |
| ciciot | rst_flag_number | 1 | no |
| ciciot | psh_flag_number | 1 | no |
| ciciot | ack_flag_number | 1 | no |
| ciciot | ece_flag_number | 1 | no |
| ciciot | cwr_flag_number | 1 | no |
| ciciot | ack_count | 1 | yes |
| ciciot | syn_count | 1 | yes |
| ciciot | fin_count | 1 | yes |
| ciciot | rst_count | 1 | yes |
| ciciot | http | 1 | no |
| ciciot | https | 1 | no |
| ciciot | dns | 1 | no |
| ciciot | telnet | 1 | no |
| ciciot | smtp | 1 | no |
| ciciot | ssh | 1 | no |
| ciciot | irc | 1 | no |
| ciciot | tcp | 1 | no |
| ciciot | udp | 1 | no |
| ciciot | dhcp | 1 | no |
| ciciot | arp | 1 | no |
| ciciot | icmp | 1 | no |
| ciciot | igmp | 1 | no |
| ciciot | ipv | 1 | no |
| ciciot | llc | 1 | no |
| ciciot | tot_sum | B (bytes) | no |
| ciciot | min | B (bytes) | no |
| ciciot | max | B (bytes) | no |
| ciciot | avg | B (bytes) | no |
| ciciot | std | B (bytes) | no |
| ciciot | tot_size | B (bytes) | no |
| ciciot | iat | T (time) | no |
| ciciot | number | 1 | yes |
| ciciot | variance | B² | no |
| cse2018 (canonical names, beyond ACI) | fwd_byts_blk | B (bytes) | no |
| cse2018 (canonical names, beyond ACI) | fwd_pkts_blk | 1 | no |
| cse2018 (canonical names, beyond ACI) | fwd_blk_rate | B/T | no |
| cse2018 (canonical names, beyond ACI) | bwd_psh | 1 | yes |
| cse2018 (canonical names, beyond ACI) | bwd_urg | 1 | yes |
| cse2018 (canonical names, beyond ACI) | subflow_bwd_pkts | 1 | yes |
| cse2018 (canonical names, beyond ACI) | idle_mean | T (time) | no |
| cse2018 (canonical names, beyond ACI) | idle_std | T (time) | no |
| cse2018 (canonical names, beyond ACI) | idle_max | T (time) | no |
| cse2018 (canonical names, beyond ACI) | idle_min | T (time) | no |
| uwf | duration | T (time) | no |
| uwf | orig_bytes | B (bytes) | no |
| uwf | resp_bytes | B (bytes) | no |
| uwf | missed_bytes | B (bytes) | no |
| uwf | orig_pkts | 1 | yes |
| uwf | orig_ip_bytes | B (bytes) | no |
| uwf | resp_pkts | 1 | yes |
| uwf | resp_ip_bytes | B (bytes) | no |
| uwf | local_orig | 1 | no |
| uwf | local_resp | 1 | no |
