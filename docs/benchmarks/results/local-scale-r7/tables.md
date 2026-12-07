
#### a-h1-1k (binary e22d92feb4c7, 2026-12-07T04:19:57+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=True)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h1 | 1 | 1k | 200 | 2000 | 2000 (2000..2000) | 0 / 1799998 | 0.768 | 1.45 | 2.206 (1.882..4.204) | 1.253 (1.454) | 100.4 (99.6..103.9) | 33.6 | 2.05 | 400..400 | 2403.0 | 0/5  | 5/5 |
| off | h1 | 1 | 1k | 200 | 12000 | 11999.9 (11999.9..12000) | 0 / 10799955 | 0.684 | 1.634 | 17.388 (9.588..112.443) | 14.867 (84.598) | 40.7 (40.4..41.3) | 34.1 | 12.29 | 2800..2800 | None | 3/5 dispatch_lag_p99,dispatch_lag_p99,dispatch_lag_p99 | 5/5 |
| on | h1 | 1 | 1k | 200 | 2000 | 2000 (2000..2000) | 0 / 1799998 | 0.788 | 1.506 | 3.393 (2.43..5.904) | 1.332 (1.522) | 106.4 (105.1..111.5) | 45.2 | 2.05 | 400..400 | 2403.0 | 0/5  | 5/5 |
| on | h1 | 1 | 1k | 200 | 12000 | 12000 (11344.4..12000) | 0 / 10681968 | 0.859 | 260.643 | 853.643 (260.492..16285.637) | 606.388 (16077.548) | 55.4 (50.1..76.9) | 46.2 | 12.29 | 2600..2800 | None | 5/5 dispatch_lag_p99,dispatch_lag_p99,dispatch_lag_p99,dispatch_lag_p99,dispatch_lag_p99,generator_queue_overflow | 5/5 |

#### b-h1-1m (binary e22d92feb4c7, 2026-12-07T05:41:14+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=True)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h1 | 1 | 1m | 200 | 400 | 400 (400..400) | 0 / 360000 | 1.857 | 3.126 | 4.077 (3.936..4.123) | 1.941 (1.963) | 672.2 (648.9..680.0) | 39.3 | 419.43 | 0..0 | 481.0 | 0/5  | 5/5 |
| on | h1 | 1 | 1m | 200 | 400 | 400 (400..400) | 0 / 360000 | 2.265 | 3.328 | 3.806 (3.729..3.953) | 1.854 (1.88) | 950.3 (946.7..961.9) | 51.4 | 419.43 | 0..0 | 481.0 | 0/5  | 5/5 |

#### c-h2 (binary e22d92feb4c7, 2026-12-07T07:36:00+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=True)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h2/h2c prior knowledge | 1 | 1k | 50 | 4000 | 4000 (4000..4000) | 0 / 3599989 | 0.866 | 1.695 | 2.036 (1.924..2.711) | 1.352 (1.364) | 64.4 (60.3..66.4) | 32.2 | 4.1 | 0..0 | 3779.7 | 0/5  | 5/5 |
| on | h2/h2 over TLS (ALPN) | 1 | 1k | 50 | 4000 | 4000 (4000..4000) | 0 / 3599994 | 0.88 | 1.744 | 2.417 (2.074..3.607) | 1.364 (1.37) | 71.7 (68.3..73.9) | 36.3 | 4.1 | 0..0 | 3779.7 | 0/5  | 5/5 |

#### d-routes (binary e22d92feb4c7, 2026-12-07T08:35:45+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=True)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h1 | 10 | 1k | 200 | 4000 | 4000 (4000..4000) | 0 / 3599992 | 0.745 | 1.459 | 1.951 (1.692..2.214) | 1.283 (1.317) | 65.1 (62.3..72.7) | 33.7 | 4.1 | 800..800 | 4805.0 | 0/5  | 5/5 |
| off | h1 | 100 | 1k | 200 | 4000 | 4000 (4000..4000) | 0 / 3599994 | 0.745 | 1.486 | 1.772 (1.636..1.828) | 1.291 (1.305) | 75.0 (70.2..77.5) | 34.1 | 4.1 | 800..800 | 5139.0 | 0/5  | 5/5 |
| off | h1 | 1000 | 1k | 200 | 4000 | 4000 (4000..4000) | 0 / 3599999 | 0.763 | 1.495 | 1.93 (1.711..2.909) | 1.309 (1.33) | 75.2 (65.5..76.4) | 38.0 | 4.1 | 800..800 | 4805.0 | 0/5  | 5/5 |

#### e-conns1000 (binary e22d92feb4c7, 2026-12-07T08:55:42+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=True)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h1 | 1 | 1k | 1000 | 4000 | 4000 (4000..4000) | 0 / 3599994 | 0.75 | 1.485 | 1.898 (1.739..2.332) | 1.295 (1.323) | 77.7 (63.3..81.1) | 54.5 | 4.1 | 0..0 | 9907.2 | 0/5  | 5/5 |

#### 100k connections, default gateway timeouts, `--levels 100000 --rate 5000 --hold 60`

| run | start TIME_WAIT gen/gw (after drain) | waited s | established / alive at end | errors | ok in window | p50 ms | p95 ms | p99 ms | max ms | gen lag p99 ms | gen stalls >50 ms (n, total s) | gw RSS peak MiB | gw cpu jiffies (total) | connect p99 ms | generator flags |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 1000/311 (before drain 1000/311) | 0.0 | 100000 / 100000 | 0 | 299997 | 0.806 | 2.586 | 20.873 | 242.931 | 1.876 | 15, 1.72 | 2554 | 4412 | 27.283 | [] |
| 2 | 0/0 (before drain 65536/898) | 58.4 | 100000 / 100000 | 0 | 299998 | 1.542 | 83.455 | 368.386 | 1140.97 | 27.543 | 43, 4.92 | 2566 | 7256 | 76.769 | ['dispatch_lag_p99=27.543ms'] |
| 3 | 0/0 (before drain 65536/2597) | 56.9 | 100000 / 100000 | 0 | 299998 | 0.877 | 6.224 | 44.204 | 271.49 | 4.069 | 52, 6.13 | 2554 | 6075 | 210.537 | [] |
