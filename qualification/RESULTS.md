# cares-rs qualification results

Recorded quiet-host qualification evidence for `cares-rs` (Rust 2024) anchored
to base commit `bb4fa4c3bdced1e6b07bd7ae0180d22a74714d61`. All six suites
passed in both `quick` and `full` modes under `--strict-tools` with zero `FAIL`
rows and all eight mandatory `NEG_CAUGHT` controls verified.

## Ledger and specification digests

- `final-quick/results.jsonl` SHA-256:
  `a38f72b0c09c11f522a47c6516e28e95cc1aec1a2c10af91f0806f7b840ea654`
  (`30 PASS`, `8 NEG_CAUGHT`, `0 FAIL`, duration `2m22s`)
- `final-full/results.jsonl` SHA-256:
  `dab1d5c04c210a2644f125105db94f4eda19edb4e6f4d447c9f154d85d845065`
  (`30 PASS`, `8 NEG_CAUGHT`, `0 FAIL`, duration `11m30s`)
- Offline `pytest`: `18 passed` (`qualification/scripts/test_*.py`).

| Spec file | SHA-256 |
| :--- | :--- |
| `result_schema.json` | `1240b8b37eedd483edff544b9b255d8090043d8d828144f8a35a14d138f5c69a` |
| `dns_golden_corpus.json` | `89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5` |
| `wire_abi_matrix.json` | `c07c01e338d37c6934eb9ae0bea0cbedd1f9cd07786e36790a08ce7a41ee3639` |
| `chaos_fuzz_matrix.json` | `fb2da8764b01199fb5a5376149ab3bef250fac24f7bda81a16459f54c6f2433e` |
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
| `compile_abi_dualtrack` | 4 | 1 | 0 | 0 pthread/abi_probe symbols, 2 tracks (`pre-release`+`stable`), hygiene consumer, musl+deny |
| `proactor_fd_timer_chaos` | 4 | 2 | 0 | 128+128 event/SQPOLL (`wait_calls=0`), 128 ABA + EMFILE rollback, panic-poison isolation, 0 FD delta |
| `fuzz_san_miri_oom` | 9 | 1 | 0 | 39,016,990 fuzz runs (0 crashes), 46 SB + 46 TB Miri, 5 ASan/LSan, 8x256 TSan (0 races), 256 OOM |
| `resilience_failover_cache` | 3 | 1 | 0 | 4 failovers + reinit, 10,000 cache hits (0 wire queries), 1,024 cancel storm (0 FD delta) |
| `bench_soak_tma_parity` | 6 | 1 | 0 | 0 hot-path allocs, IPC 4.34, 8.69% TMA linearity, 29.2M soak queries (300s, 0 errors, 0 FD delta) |

## Negative controls verified (8 of 8)

1. `dns_wire_conformance.neg_txid_or_qname_spoof_accepted`: `NEG_CAUGHT`
   (`spoof_response_accepted`, live timeout plus TXID and QNAME mismatch).
2. `dns_wire_conformance.neg_dnssec_mixed_or_truncated_ignored`: `NEG_CAUGHT`
   (`truncated_or_dnssec_mishandled`, `IGNORE_TRUNCATION` suppresses fallback).
3. `compile_abi_dualtrack.neg_threaded_cares_or_abi_escape`: `NEG_CAUGHT`
   (`threaded_cares_or_abi_escape`, header/symbol mutation plus `rustc`
   lifetime escape error).
4. `proactor_fd_timer_chaos.neg_fd_or_timer_leak_injected`: `NEG_CAUGHT`
   (`fd_or_timer_leak_detected`, injected FD caught with `fd_delta=1`).
5. `proactor_fd_timer_chaos.neg_stale_cqe_or_reentrant_drive_accepted`:
   `NEG_CAUGHT` (`stale_cqe_or_reentrant_drive_violation`, stale CQE and
   reentrant drive caught).
6. `fuzz_san_miri_oom.neg_corrupted_rr_or_ub_injected`: `NEG_CAUGHT`
   (`corrupted_rr_or_ub_detected`, 5 malformed wire and RR inputs rejected).
7. `resilience_failover_cache.neg_cache_servfail_or_slot_exhaustion`:
   `NEG_CAUGHT` (`slot_exhaustion_or_servfail_cached`, stale handle and
   SERVFAIL non-caching verified).
8. `bench_soak_tma_parity.neg_hotpath_alloc_or_regression_injected`:
   `NEG_CAUGHT` (`hotpath_allocation_detected`, pointer-escaped `Box::new`
   caught with `hotpath_allocs=1`).

## Pillar 4 fuzzing and Miri breakdown (full mode)

| Target | Executions or tests | Crashes or failures |
| :--- | ---: | ---: |
| `fuzz_wire_parse_roundtrip` | 4,655,879 | 0 |
| `fuzz_query_table_decode` | 30,844,263 | 0 |
| `fuzz_hosts_and_options` | 2,633,835 | 0 |
| `fuzz_tcp_stream_framing` | 514,912 | 0 |
| `fuzz_state_machine_ops` | 368,101 | 0 |
| `miri_sb_tb_pure_modules` | 46 SB + 46 TB | 0 |

Total: `39,016,990` fuzz executions with `0` crashes and `92` Miri executions
with `0` undefined behavior.

## Pillar 6 performance and cross-language parity (full mode)

### Micro-hotpath TMA and 300s soak

- `micro_hotpath_tma` (9,000,000 ops): `hotpath_allocs=0`,
  `query_table_ns_per_op=26.806`, `record_extract_ns_per_op=14.197`,
  `flush_unchanged_ns_per_op=12.690`, `pmu_cycles=1,415,195,089`,
  `pmu_instructions=6,138,387,839`, `ipc=4.3375`,
  `three_point_linearity_pct=8.686`, `branch_misses_per_op=0.000510`.
- `mixed_soak` (300.0s): `29,219,882` queries completed (`97,399.48 QPS`),
  `p50_us=9.0`, `p99_us=18.0`, `rss_delta_kb=2556`, `fd_delta=0`, `errors=0`.

### Bidirectional parity vs `cares`

Both repositories verified the identical 17-case `dns_golden_corpus.json`
(`89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5`):

- Exact field-by-field semantic matches: `16 / 17` (`0` unexpected mismatches).
- Documented upstream `c-ares` delta (`1 / 17`): `caa_empty_value_rfc8659`
  (`0 issue ""`, RDLENGTH 7). `cares-rs` `pre-release` (`c-ares-main`) parses
  and round-trips it cleanly, while `cares` (linked to vcpkg `c-ares 1.34.9`)
  and `cares-rs` `stable` reject zero-length CAA values with `ARES_EBADRESP`.
  Both repositories parse RFC 8659 Sec 4.2 `caa_prohibition_semicolon`
  (`0 issue ";"`) identically.

| Case | Metric | cares-rs (Rust) | cares (C++26) | Ratio (rs/cpp) |
| :--- | :--- | ---: | ---: | ---: |
| `micro_hotpath_tma` | `query_table_ns_per_op` | 26.806 | 16.580 | 1.6168 |
| `micro_hotpath_tma` | `record_extract_ns_per_op` | 14.197 | 10.549 | 1.3458 |
| `micro_hotpath_tma` | `flush_unchanged_ns_per_op` | 12.690 | 68.815 | 0.1844 |
| `micro_hotpath_tma` | `ipc` | 4.3375 | 4.3461 | 0.9980 |
| `e2e_udp_event_driven` | `throughput_qps` | 8000.37 | 8000.39 | 1.0000 |
| `e2e_udp_event_driven` | `p50_us` | 8.0 | 3.548 | 2.2548 |
| `e2e_udp_event_driven` | `p99_us` | 25.0 | 20.681 | 1.2088 |
| `e2e_udp_event_driven` | `p999_us` | 51.0 | 32.436 | 1.5723 |
| `e2e_udp_sqpoll` | `throughput_qps` | 8000.37 | 8000.39 | 1.0000 |
| `e2e_udp_sqpoll` | `p50_us` | 9.0 | 2.031 | 4.4313 |
| `e2e_udp_sqpoll` | `p99_us` | 12.0 | 2.475 | 4.8485 |
| `e2e_udp_sqpoll` | `p999_us` | 35.0 | 4.351 | 8.0441 |
| `e2e_tcp_fallback` | `throughput_qps` | 1500.36 | 1500.37 | 1.0000 |
| `e2e_tcp_fallback` | `p50_us` | 19.0 | 3.936 | 4.8272 |
| `e2e_tcp_fallback` | `p99_us` | 51.0 | 21.702 | 2.3500 |
| `e2e_tcp_fallback` | `p999_us` | 85.0 | 37.447 | 2.2699 |
