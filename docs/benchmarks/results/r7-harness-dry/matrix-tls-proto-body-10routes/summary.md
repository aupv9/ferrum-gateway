### Throughput / latency sweep (indicative)

> INDICATIVE, NON-AUTHORITATIVE: single macOS laptop, colima Linux VM, load generator, gateway and upstream are containers on the same VM (docker bridge). Not a dedicated-host benchmark and not comparable to any NGINX or production result.
> run 2026-12-06T14:11:46+00:00, binary ea6f16990dde, binary from image ferrum-gateway:dev (sha256:95c9119da6a96005457c4dedc2b54922e901771c19df52250266493243deb2e3); source commit NOT implied

warmup 2.0 s, window 6.0 s, repetitions 1, TDD section 16 timing met: False; gateway timeouts: defaults

| TLS | proto | routes | body | conns | offered rps | reps | achieved ok rps (median, min..max) | MB/s | p50 ms | p95 ms | p99 ms (median, min..max) | generator lag p50 / p99 ms | latency floor-dominated | error rate (median, max) | gw CPU us/req (approx) | gw RSS MiB | req/client conn | upstream conns opened | flags |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h1 | 10 | 1k | 20 | 300 | 1 | 300.0 (300.0..300.0) | 0.31 | 0.95 | 1.65 | 2.33 (2.33..2.33) | 0.68 / 1.38 | True | 0.00000, 0.00000 | 154.2 | 26.8 | 121.0 | 15 | - |
| off | h1 | 10 | 1m | 20 | 20 | 1 | 20.0 (20.0..20.0) | 20.97 | 2.53 | 4.71 | 6.61 (6.61..6.61) | 0.76 / 1.66 | False | 0.00000, 0.00000 | 1375.0 | 31.8 | 9.0 | 5 | - |
| off | h2 (h2c) | 10 | 1k | 20 | 300 | 1 | 300.0 (300.0..300.0) | 0.31 | 1.12 | 2.52 | 3.87 (3.87..3.87) | 0.68 / 1.45 | False | 0.00000, 0.00000 | 158.3 | 28.8 | 121.0 | 0 | - |
| off | h2 (h2c) | 10 | 1m | 20 | 20 | 1 | 20.0 (20.0..20.0) | 20.97 | 6.33 | 10.32 | 11.51 (11.51..11.51) | 0.95 / 2.10 | False | 0.00000, 0.00000 | 1500.0 | 32.3 | 9.0 | 0 | - |
| on | h1 | 10 | 1k | 20 | 300 | 1 | 300.0 (300.0..300.0) | 0.31 | 1.26 | 2.25 | 2.77 (2.77..2.77) | 0.81 / 1.84 | True | 0.00000, 0.00000 | 245.8 | 28.7 | 121.0 | 20 | - |
| on | h1 | 10 | 1m | 20 | 20 | 1 | 20.0 (20.0..20.0) | 20.97 | 4.23 | 7.38 | 7.89 (7.89..7.89) | 0.80 / 1.85 | False | 0.00000, 0.00000 | 2187.5 | 30.7 | 9.0 | 0 | - |
| on | h2 (ALPN) | 10 | 1k | 20 | 300 | 1 | 300.0 (300.0..300.0) | 0.31 | 1.55 | 2.78 | 3.45 (3.45..3.45) | 0.78 / 1.86 | True | 0.00000, 0.00000 | 275.0 | 30.6 | 121.0 | 0 | - |
| on | h2 (ALPN) | 10 | 1m | 20 | 20 | 1 | 20.0 (20.0..20.0) | 20.97 | 6.04 | 11.84 | 13.38 (13.38..13.38) | 0.76 / 2.12 | False | 0.00000, 0.00000 | 1937.5 | 31.3 | 9.0 | 0 | - |
