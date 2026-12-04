# Local indicative benchmark (NON-AUTHORITATIVE)

**No measurements were obtained.** The harness (`benchmarks/local_docker.py`: fixture upstream, NGINX and Ferrum containers with pinned CPU sets 2 and 3, k6 runner on CPUs 4-5, HTTP/1.1 keep-alive and no-keep-alive, 1 KiB and 1 MiB payloads, 10 routes, CPU per request from cgroup `cpu.stat`) was written and smoke-tested once in quick mode (3 s runs, 1 KiB, 1500 rps, both targets 0 failures, 0 drops, 80.0 vs 118.6 CPU microseconds per request for NGINX vs Ferrum). That single 3 s run is a harness check, not a result, and must not be quoted.

The full run was not executed because the host disk filled during the same session and damaged the shared docker VM store (see `docs/release.md`, Incident). Any future numbers from this harness come from one shared VM and are not production claims (PRD). Run: `python3 benchmarks/local_docker.py --ferrum-image <image> --out <new dir>`.
