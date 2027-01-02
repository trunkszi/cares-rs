# cares-rs qualification results

Recorded quiet-host qualification evidence for `cares-rs` (Rust 2024) anchored
to verified `main` base commit `4bac1e26edec1c03d0b5d552334c4ccf4c3084dd`
(`git rev-parse HEAD^{tree}`: `df9419b50f974676de091c7d5dd5a9d281bc5476`).
All six suites passed in both `quick` and `full` modes under `--strict-tools`
with zero `FAIL` rows and all eight mandatory `NEG_CAUGHT` controls verified.

## Ledger, tree, and specification digests

- `final-quick/results.jsonl` SHA-256:
  `28a61cf1ddbb8e9e09c36dc05d59bfb663b6958660c6b60dff5ba0062f937bd8`
  (`30 PASS`, `8 NEG_CAUGHT`, `0 FAIL`, duration `3m04s`,
  `uprof_pcm.csv` `3356` bytes)
- `final-full/results.jsonl` SHA-256:
  `319def5a108f86d41524ecb962cfb63fcfc4d601835e938c0db31d1541b9dd2a`
  (`30 PASS`, `8 NEG_CAUGHT`, `0 FAIL`, duration `11m30s`,
  `uprof_pcm.csv` `3360` bytes)
- Offline `pytest`: `20 passed` (`qualification/scripts/test_*.py`).

Verify the immutable tested subtrees directly on any commit or squash-merge
with `git rev-parse HEAD:<path>`:

| Tested subtree | Git tree SHA-1 |
| :--- | :--- |
| `crates` | `41de19ff5ee95541ad3b75a0cbe369aebfae323a` |
| `qualification/spec` | `e70902c9fc393bd424b15c3cfb55963b4f8b5809` |
| `qualification/src` | `29fe44692a5cdcabc20401797904a196a7220c2a` |
| `qualification/scripts` | `3e12cc96e925a70f79d0c70e95500556e636201e` |
| `qualification/fuzz` | `098d5d918cb0d3a916cd3f4e58fbd3f63ab590d8` |

Verify frozen specification digests with
`(cd qualification/spec && sha256sum -c SHA256SUMS)`:

| Spec file | SHA-256 |
| :--- | :--- |
| `result_schema.json` | `1240b8b37eedd483edff544b9b255d8090043d8d828144f8a35a14d138f5c69a` |
| `dns_golden_corpus.json` | `89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5` |
| `wire_abi_matrix.json` | `c07c01e338d37c6934eb9ae0bea0cbedd1f9cd07786e36790a08ce7a41ee3639` |
| `chaos_fuzz_matrix.json` | `ae752337ca9758ce136de43f5756997e6885d68bde27ec45b5136375a588d46d` |
| `resilience_perf_matrix.json` | `93d10110d40fddca637b9933e01df0fd95db52452a965dc893b99954e34398bc` |

## Verified host toolchain

- Rust toolchain: `rustc 1.103.0-nightly (33686a574 2026-12-24)`,
  `cargo 1.103.0-nightly (09f5d233d 2026-12-22)`, `cargo-miri 0.1.0`,
  `cargo-fuzz 0.13.2`, `cargo-nextest 0.9.118`, `cargo-deny 0.20.2`.
- DNS peers: `dnsmasq 2.91`, Docker 29.9.3 with pinned `coredns/coredns:1.12.0`
  (`sha256:40384aa1f5ea6bfdc77997d243aec73da05f27aed0c5e9d65bfa98933c519d97`).
- Hardware and analysis tools: `perf 6.8.12`, `AMDuProfCLI 5.3.521.0`,
  `AMDuProfPcm 5.3.521.0`, `llvm-mca 23.0.0`, `llvm-nm 23.0.0`,
  `llvm-objdump 23.0.0`, `pytest 9.1.0`, `rumdl 0.3.2`, Linux `io_uring`
  SQPOLL (`sqpoll_supported`).
- Linked `c-ares` tracks: `pre-release` (`c-ares-main`, reported version
  `1.34.5`) and `stable` (`c-ares 1.34.9`).

## Suite summary (full mode)

| Suite | PASS | NEG_CAUGHT | FAIL | Key full-mode evidence |
| :--- | ---: | ---: | ---: | :--- |
| `dns_wire_conformance` | 4 | 2 | 0 | 17 corpus cases (`14` valid + roundtrip, `3` malformed), 10 dnsmasq, 12 CoreDNS, 9 adversarial |
| `compile_abi_dualtrack` | 4 | 1 | 0 | 0 pthread or `abi_probe` symbols, 2 tracks (`pre-release` + `stable`), hygiene consumer, musl + deny |
| `proactor_fd_timer_chaos` | 4 | 2 | 0 | 128+128 event and SQPOLL (`wait_calls=0`), 128 ABA + EMFILE rollback, panic-poison isolation, 0 FD delta |
| `fuzz_san_miri_oom` | 9 | 1 | 0 | 38,715,835 fuzz runs (0 crashes), 46 SB + 46 TB Miri, 5 ASan/LSan, 8x256 TSan (0 races), 256 OOM |
| `resilience_failover_cache` | 3 | 1 | 0 | 4 failovers + reinit, 10,000 cache hits (0 wire queries), 1,024 cancel storm (0 FD delta) |
| `bench_soak_tma_parity` | 6 | 1 | 0 | 0 hot-path allocs, IPC 4.38, 6.84% TMA linearity, `uprof_pcm.csv` 3360B, 29.6M 100%-wire soak queries |

## Negative controls verified (8 of 8)

1. `dns_wire_conformance.neg_txid_or_qname_spoof_accepted`: `NEG_CAUGHT`
   (`spoof_response_accepted`, live timeout plus shared `validate_dns_response`
   catching `txid_mismatch` and `qname_mismatch`).
2. `dns_wire_conformance.neg_dnssec_mixed_or_truncated_ignored`: `NEG_CAUGHT`
   (`truncated_or_dnssec_mishandled`, `IGNORE_TRUNCATION` suppresses fallback).
3. `compile_abi_dualtrack.neg_threaded_cares_or_abi_escape`: `NEG_CAUGHT`
   (`threaded_cares_or_abi_escape`, header and symbol mutation plus `rustc`
   lifetime escape error).
4. `proactor_fd_timer_chaos.neg_fd_or_timer_leak_injected`: `NEG_CAUGHT`
   (`fd_or_timer_leak_detected`, injected FD caught with `fd_delta=1`).
5. `proactor_fd_timer_chaos.neg_stale_cqe_or_reentrant_drive_accepted`:
   `NEG_CAUGHT` (`stale_cqe_or_reentrant_drive_violation`,
   `baseline_accepted=1`, `forged_cqe_rejected=1`, `reentrant_rejected=1`,
   `mutants_rejected=2`).
6. `fuzz_san_miri_oom.neg_corrupted_rr_or_ub_injected`: `NEG_CAUGHT`
   (`corrupted_rr_or_ub_detected`, `codec_rejected=5`, `miri_ub_caught=1` via
   `miri_ub_mutant`, `asan_ub_caught=1` via live ASan `neg-asan-mutant`).
7. `resilience_failover_cache.neg_cache_servfail_or_slot_exhaustion`:
   `NEG_CAUGHT` (`slot_exhaustion_or_servfail_cached`, stale handle and
   SERVFAIL non-caching verified).
8. `bench_soak_tma_parity.neg_hotpath_alloc_or_regression_injected`:
   `NEG_CAUGHT` (`hotpath_allocation_detected`, pointer-escaped `Box::new`
   caught with `hotpath_allocs=1`).

## Pillar 4 fuzzing and Miri breakdown (full mode)

| Target | Executions or tests | Crashes or failures |
| :--- | ---: | ---: |
| `fuzz_wire_parse_roundtrip` | 5,101,848 | 0 |
| `fuzz_query_table_decode` | 30,569,744 | 0 |
| `fuzz_hosts_and_options` | 2,192,230 | 0 |
| `fuzz_tcp_stream_framing` | 507,764 | 0 |
| `fuzz_state_machine_ops` | 344,249 | 0 |
| `miri_sb_tb_pure_modules` | 46 SB + 46 TB | 0 |

Total: `38,715,835` fuzz executions with `0` crashes and `92` Miri executions
with `0` undefined behavior.

## Pillar 6 performance and cross-language parity

### Micro-hotpath TMA and 300s 100%-wire soak (full mode)

- `micro_hotpath_tma` (9,000,000 ops): `hotpath_allocs=0`,
  `query_table_ns_per_op=23.556`, `record_extract_ns_per_op=6.317`,
  `flush_unchanged_ns_per_op=12.553`, `pmu_cycles=1,080,581,403`,
  `pmu_instructions=4,729,921,747`, `ipc=4.3772`,
  `three_point_linearity_pct=6.838`, `branch_misses_per_op=0.000307`,
  `uprof_pcm.csv` `3360` bytes.
- `mixed_soak` (300.0s, `query_cache_ttl=ZERO`, 100% real loopback UDP and TCP
  wire traffic): `29,573,631` queries completed (`98,578.56 QPS`),
  `p50_us=8.959`, `p99_us=18.447`, `rss_delta_kb=1868`, `fd_delta=0`,
  `errors=0`. (C++ `cares` full 300s soak on the identical 100%-wire workload:
  `26,425,423` ops, `88,084.74 QPS`, `p50_us=9.5`, `p99_us=18.5`,
  `fd_delta=0`, `errors=0`.)

### Same-session interleaved A-B-B-A benchmark (`full` scale)

Measured in one quiet-host session in `cpp -> rust -> rust -> cpp` order,
pinned to physical core `1` for micro workloads and sharing one loopback
`fast_dns_responder` (`TTL=0` to disable `c-ares` internal qcache) per E2E
mode. Ratio is `cares-rs / cares` (values below `1.0` mean lower Rust latency;
values above `1.0` mean higher Rust QPS or higher Rust latency).

| Case | Metric | cares-rs avg (drift) | cares C++ avg (drift) | Ratio (rs/cpp) |
| :--- | :--- | ---: | ---: | ---: |
| `micro_hotpath_tma` | `query_table_ns_per_op` | 24.603 (14.02%) | 17.207 (1.08%) | 1.4298 |
| `micro_hotpath_tma` | `record_extract_ns_per_op` | 6.313 (0.40%) | 10.566 (0.80%) | 0.5974 |
| `micro_hotpath_tma` | `flush_unchanged_ns_per_op` | 12.503 (0.04%) | 1.797 (5.12%) | 6.9575 |
| `e2e_udp_event_driven` | `throughput_qps` | 8000.364 (0.00%) | 8000.335 (0.00%) | 1.0000 |
| `e2e_udp_event_driven` | `p50_us` | 8.450 (2.38%) | 12.351 (0.29%) | 0.6841 |
| `e2e_udp_event_driven` | `p99_us` | 25.806 (0.46%) | 30.500 (7.71%) | 0.8461 |
| `e2e_udp_event_driven` | `p999_us` | 33.773 (14.06%) | 60.120 (18.38%) | 0.5618 |
| `e2e_udp_sqpoll` | `throughput_qps` | 8000.361 (0.00%) | 8000.370 (0.00%) | 1.0000 |
| `e2e_udp_sqpoll` | `p50_us` | 9.405 (1.24%) | 8.604 (0.82%) | 1.0931 |
| `e2e_udp_sqpoll` | `p99_us` | 18.893 (76.28%) | 16.486 (54.28%) | 1.1460 |
| `e2e_udp_sqpoll` | `p999_us` | 32.312 (26.22%) | 32.871 (12.58%) | 0.9830 |
| `e2e_tcp_fallback` | `throughput_qps` | 1500.359 (0.00%) | 1500.355 (0.00%) | 1.0000 |
| `e2e_tcp_fallback` | `p50_us` | 30.745 (1.29%) | 28.152 (27.60%) | 1.0921 |
| `e2e_tcp_fallback` | `p99_us` | 60.331 (9.81%) | 63.051 (10.83%) | 0.9569 |
| `e2e_tcp_fallback` | `p999_us` | 161.921 (65.27%) | 121.835 (16.55%) | 1.3290 |

Cross-checked with `cares-rs`'s own `--interleaved-abba --mode quick` runner
sharing Rust `fast_dns_responder --ttl 0` on core `15`: `e2e_udp_sqpoll`
`p50_us=10.130` vs `9.543` (`1.0615`), `p99_us=19.181` vs `19.128` (`1.0027`),
and `p999_us=42.022` vs `40.299` (`1.0428`).

### Golden corpus and fuzz-corpus differential wire parity

1. Frozen 17-case `dns_golden_corpus.json`
   (`89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5`): `16 / 17`
   exact canonical matches, `1` documented `c-ares 1.34.9` vs `c-ares-main`
   empty-CAA delta (`caa_empty_value_rfc8659`), and `0` mismatches.
2. Live fuzz-corpus differential replay (`diff_fuzz_corpus.py` across tracked
   seeds plus both `final-full` `fuzz_wire_parse_roundtrip` corpora, `358`
   unique SHA-256 packets):

| Outcome | Unique packets |
| :--- | ---: |
| Exact matches (both parsed or both rejected) | 345 |
| Documented upstream `c-ares 1.34.9` vs `c-ares-main` deltas | 13 |
| Unexplained mismatches | 0 |

The `13` upstream parser deltas break down into `4` `empty_caa_rfc8659`
packets, `3` `out_of_section_opt_ext_rcode` packets (OPT in Answer or
Authority), and `6` `dnssec_native_rr_validation` packets (malformed `RRSIG`
and `NSEC` RDATA rejected by `c-ares-main` native DNSSEC parsers vs opaque
`RAW_RR` in `c-ares 1.34.9`).
