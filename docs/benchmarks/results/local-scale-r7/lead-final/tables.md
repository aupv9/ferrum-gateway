(sweep: 3 repetitions per step; the '/5' in the flagged and verified columns reads '/3')

#### sweep-4000-12000 (binary 7d57ec828985, 2026-12-07T15:12:03+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=False)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h1 | 1 | 1k | 200 | 4000 | 4000 (4000..4000) | 0 / 719999 | 0.746 | 1.562 | 2.243 (2.001..7.647) | 1.451 (2.626) | 62.4 (59.9..68.2) | 33.7 | 4.1 | 200..200 | 1402.0 | 0/5  | 3/5 |
| off | h1 | 1 | 1k | 200 | 12000 | 12000 (11999.9..12000) | 0 / 2159993 | 0.676 | 1.647 | 5.119 (2.495..25.251) | 1.528 (3.693) | 39.7 (39.7..40.2) | 33.9 | 12.29 | 800..800 | None | 0/5  | 3/5 |

#### 100k connections, default gateway timeouts, `--levels 100000 --rate 5000 --hold 60`

| run | start TIME_WAIT gen/gw (after drain) | waited s | established / alive at end | errors | ok in window | p50 ms | p95 ms | p99 ms | max ms | gen lag p99 ms | gen stalls >50 ms (n, total s) | gw RSS peak MiB | gw cpu jiffies (total) | connect p99 ms | generator flags |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 0/0 (before drain 200/983) | 59.0 | 100000 / 100000 | 0 | 300000 | 0.937 | 6.463 | 56.85 | 440.375 | 2.682 | 17, 2.45 | 2554 | 6333 | 72.082 | [] |
| 2 | 0/0 (before drain 65536/1189) | 61.0 | 100000 / 100000 | 0 | 300000 | 0.907 | 4.185 | 42.942 | 303.473 | 3.071 | 19, 1.89 | 2551 | 5750 | 44.339 | [] |
| 3 | 0/0 (before drain 65536/953) | 56.7 | 100000 / 100000 | 0 | 299999 | 0.917 | 4.759 | 38.591 | 305.456 | 2.413 | 16, 1.88 | 2552 | 5826 | 39.512 | [] |
run 1: binary 7d57ec828985e735de4b6ba739bdd29e4f1b9bcda93db3e4678bca70b6ba6533
run 2: binary 7d57ec828985e735de4b6ba739bdd29e4f1b9bcda93db3e4678bca70b6ba6533
run 3: binary 7d57ec828985e735de4b6ba739bdd29e4f1b9bcda93db3e4678bca70b6ba6533
