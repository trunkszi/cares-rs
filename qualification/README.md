# cares-rs qualification suite

Standalone six-pillar qualification suite for `cares-rs` (Rust 2024). The root
`Cargo.toml` excludes `qualification`, `qualification/fuzz`, and
`qualification/consumers/hygiene_check` so workspace builds and root `Cargo.lock`
stay unchanged.

## Directory layout

- `Cargo.toml` and `src/`: standalone `cares-qualification` crate with six
  native binaries (`fast_dns_responder`, `wire_conformance_driver`,
  `chaos_driver`, `oom_tsan_driver`, `resilience_driver`, and
  `bench_soak_tma_driver`).
- `fuzz/`: standalone `cares-fuzz` crate with five `cargo-fuzz` targets and
  read-only seed corpora.
- `consumers/hygiene_check/`: external consumer verifying proc-macro hygiene
  under shadowed standard identifiers without prelude imports.
- `spec/`: frozen JSON matrices, result schema, shared 17-case RFC wire corpus
  (`dns_golden_corpus.json`), and `SHA256SUMS`.
- `scripts/`: orchestrator (`run.py`), host preflight (`prepare_host.py`),
  ledger engine (`ledger.py`), loopback DNS peers (`dns_peers.py`), six suite
  runners, `compare_cross_lang.py`, `diff_fuzz_corpus.py`, and offline `pytest`
  unit tests.
- `RESULTS.md`: recorded quiet-host evidence ledger and cross-language parity.

## Six pillars and eight negative controls

1. `dns_wire_conformance`: 17-case RFC wire corpus, live `dnsmasq` and pinned
   Docker `coredns` interop (`USE_TCP | STAY_OPEN | EDNS`), 9 adversarial wire
   and TCP framing checks, and 2 negative controls
   (`neg_txid_or_qname_spoof_accepted`,
   `neg_dnssec_mixed_or_truncated_ignored`).
2. `compile_abi_dualtrack`: static threadless `libcares.a` and `abi_probe`
   symbol audit, dual `pre-release` (`c-ares-main`) and `stable` (`c-ares
   1.34.9`) ABI checks, compile-contract and macro-hygiene consumer tests,
   musl static check and `cargo-deny`, and 1 negative control
   (`neg_threaded_cares_or_abi_escape`).
3. `proactor_fd_timer_chaos`: event-driven and SQPOLL (`wait_calls=0`) ring
   modes, high-FD ABA and `EMFILE` rollback, timer reconciliation and tiny-ring
   backpressure, shared proactor panic-poison isolation and reentrant drive
   rejection, and 2 negative controls (`neg_fd_or_timer_leak_injected`,
   `neg_stale_cqe_or_reentrant_drive_accepted`, verifying baseline acceptance
   plus both forged-CQE and reentrant-drive mutants).
4. `fuzz_san_miri_oom`: five `cargo-fuzz` targets (8s quick, 60s full, 1024 MiB
   RSS cap), Miri Stacked Borrows and Tree Borrows on pure-Rust modules, live
   ASan/LSan FFI suite, 8-thread TSan lifecycle stress with instrumented C
   `libcares.a`, allocator OOM fault sweep, and 1 negative control
   (`neg_corrupted_rr_or_ub_injected`, verifying malformed codec rejection plus
   live Miri UB and ASan heap-overflow mutants).
5. `resilience_failover_cache`: blackhole, REFUSED, and SERVFAIL failover with
   `server_state_callback` and `reinit`, 10,000-hit cache contract and hosts
   lookup, dual-stack failover and cancel storm, and 1 negative control
   (`neg_cache_servfail_or_slot_exhaustion`).
6. `bench_soak_tma_parity`: zero-alloc micro-hotpath with core-pinned 3-point
   PMU linearity, strict `AMDuProfPcm` CSV capture, and `llvm-mca` audit,
   paced open-loop UDP event-driven, UDP SQPOLL, and TCP fallback latency at
   nanosecond resolution, 15s and 300s 100%-wire mixed soak, golden-corpus
   semantic parity, and 1 negative control
   (`neg_hotpath_alloc_or_regression_injected`).

## Prerequisites

Run the host preflight check before starting live suites:

```bash
python3 -B qualification/scripts/prepare_host.py --check --strict-tools
```

Required tools include nightly `rustc` and `cargo`, `cargo-miri`, `cargo-fuzz`,
`cargo-nextest`, `cargo-deny`, `dnsmasq 2.91`, Docker with pinned
`coredns/coredns:1.12.0`
(`sha256:40384aa1f5ea6bfdc77997d243aec73da05f27aed0c5e9d65bfa98933c519d97`),
`perf`, `AMDuProfCLI`, `AMDuProfPcm`, `llvm-mca 23`, `llvm-nm 23`,
`llvm-objdump 23`, `pytest`, `rumdl`, and Linux `io_uring` with
`IORING_SETUP_SQPOLL`.

## Run commands

Verify frozen specification checksums and offline unit tests:

```bash
(cd qualification/spec && sha256sum -c SHA256SUMS)
pytest -q qualification/scripts/test_*.py
```

Run the quick or full strict qualification ledger under
`/run/lock/cares-qual.lock`:

```bash
python3 -B qualification/scripts/run.py --suite all --mode quick \
	--strict-tools --out-dir qualification/out/final-quick
python3 -B qualification/scripts/run.py --suite all --mode full \
	--strict-tools --out-dir qualification/out/final-full
```

Run a single suite by name:

```bash
python3 -B qualification/scripts/run.py --suite dns_wire_conformance \
	--mode quick --strict-tools
```

Compare full ledgers offline against `cares`:

```bash
python3 -B qualification/scripts/compare_cross_lang.py \
	--rust-ledger qualification/out/final-full/results.jsonl \
	--cpp-ledger ../cares/qualification/out/final-full/results.jsonl \
	--out-json qualification/out/final-full/cross_lang_parity.json \
	--out-md qualification/out/final-full/cross_lang_parity.md
```

Run a same-session interleaved A-B-B-A benchmark pinned to one physical core
with a single shared loopback responder (`--ttl 0` disables `c-ares` qcache):

```bash
python3 -B qualification/scripts/compare_cross_lang.py --interleaved-abba \
	--mode full \
	--cpp-driver ../cares/qualification/build/clang-release/bin/bench_soak_tma_driver \
	--rust-driver qualification/target/drivers/release/bench_soak_tma_driver \
	--responder qualification/target/drivers/release/fast_dns_responder \
	--out-json qualification/out/final-full/abba_parity.json \
	--out-md qualification/out/final-full/abba_parity.md
```

Replay deduplicated fuzz corpora differentially through both wire parsers:

```bash
python3 -B qualification/scripts/diff_fuzz_corpus.py \
	--cpp-driver ../cares/qualification/build/clang-release/bin/wire_conformance_driver \
	--rust-driver qualification/target/drivers/release/wire_conformance_driver \
	--cpp-corpus-dir ../cares/qualification/out/final-full/fuzz_san_miri_oom/corpus/fuzz_wire_parse_roundtrip \
	--cpp-corpus-dir ../cares/qualification/fuzz/corpus/fuzz_wire_parse_roundtrip \
	--rust-corpus-dir qualification/out/final-full/fuzz_san_miri_oom/fuzz_corpus/fuzz_wire_parse_roundtrip \
	--rust-corpus-dir qualification/fuzz/corpus/fuzz_wire_parse_roundtrip \
	--out-json qualification/out/final-full/fuzz_diff_report.json \
	--out-md qualification/out/final-full/fuzz_diff_report.md
```
