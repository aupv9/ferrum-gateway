Round 6 lane A evidence (INDICATIVE: one macOS laptop, Apple M4, colima 6 vCPU Linux VM, native arm64; generator (cpus 0,1), gateway (cpus 2,3) and nginx upstream (cpus 4,5)
share it; other lanes ran cargo builds and a k3d cluster on the same host/VM during these runs, so run-to-run variance includes that disturbance).

fd_pairing.json             tests/scale/fd_pairing.py after F-040 (command in docs/benchmarks/local-scale.md)
SUMMARY.tsv                 one row per 100k-connection run, generated from the conns.json files (columns in the header)
<dir>/conns.json            raw scale.py output; <dir>/probe.txt = 3 s samples taken from outside (nginx established connections on :8080, gateway fds, jiffies, /proc/net/sockstat TCP line)
profile100k*/, profile-pool1024/   perf (privileged throwaway container, --pid=container:ferrum-scale-gw, perf record -F 199 -g --call-graph fp) text reports; perf.data deleted (2.5 MB each)
Command shape (every row): tests/linux/run.sh scale run conns --levels 100000 --hold 60 --rate 5000 [--touch-idle N] [--gw-env FERRUM_UPSTREAM_POOL_SIZE=N] --out <dir>
Binaries (sha256 prefix in SUMMARY.tsv, full in each conns.json meta.binary_sha256): 93f7c6b0a7d2 = F-040 only; 397453e06146 = + pool knob (default 128); a0cdd442703c = + default pool 1024;
616c021609e6 = + F-042 watchdog; 275ed57ce495 = final (+ killable peek). binary-final.sha256 = the final one.
