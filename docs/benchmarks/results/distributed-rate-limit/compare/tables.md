_INDICATIVE, NON-AUTHORITATIVE: one 4-vCPU Linux VM; the generator, the gateways, the upstream and Redis (TLS, loopback) share the host (pinned CPU sets), so Redis is 'in the same zone' only in the sense of the same host. Not a capacity claim for separate hosts._

- `compare`: compare 2026-12-20T20:52:36+00:00, harness 9628a170733f dirty=True, binaries base `2df0166c9249`, cand `bc838832c1f0`, cpusets {'loadgen': '0', 'upstream': '1', 'gateways': '2,3', 'redis': '2,3'}, warm-up 15.0 s, window 75.0 s (incl. warm-up)

| shape | offered rps | mode | runs | achieved rps | p50 ms | p95 ms | p99 ms median (min..max) | gw CPU us/req | gw cores | host busy / steal | gw RSS MiB (peak) | Redis CPU | evalsha us/call | FR-19 outcomes (all runs) | errors (all runs) | flagged runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| balanced | 2000 | base | 10 | 2000.0 (2000.0..2000.0) | 0.750 (0.722..0.848) | 1.520 (1.373..2.380) | 2.742 (1.933..4.266) | 136.1 (126.6..174.8) | 0.27 (0.25..0.35) | 0.14 / 0.017 | 30.3 | - | - | - | 0 | 0/10  |
| balanced | 2000 | disabled | 10 | 2000.0 (2000.0..2000.0) | 0.768 (0.705..0.854) | 1.621 (1.383..2.229) | 2.837 (2.148..3.950) | 139.4 (126.3..178.3) | 0.28 (0.25..0.36) | 0.14 / 0.017 | 30.6 | - | - | - | 0 | 0/10  |
| balanced | 2000 | local | 5 | 2000.0 (2000.0..2000.0) | 0.793 (0.744..0.842) | 1.719 (1.556..2.238) | 3.112 (2.865..3.885) | 148.0 (137.9..162.5) | 0.30 (0.28..0.33) | 0.14 / 0.021 | 32.6 | - | - | - | 0 | 0/5  |
| balanced | 2000 | hot | 5 | 2000.0 (2000.0..2000.0) | 0.774 (0.711..0.853) | 2.122 (1.726..2.252) | 4.055 (2.754..4.945) | 235.4 (228.9..281.2) | 0.47 (0.46..0.56) | 0.23 / 0.024 | 32.3 | 0.14 (0.13..0.16) | 33.52 (31.57..37.85) | allowed/none 750898 | 0 | 0/5  |
| balanced | 2000 | many | 5 | 2000.0 (2000.0..2000.0) | 0.790 (0.741..0.876) | 2.025 (1.793..2.369) | 3.904 (3.257..4.460) | 250.8 (224.0..290.6) | 0.50 (0.45..0.58) | 0.23 / 0.021 | 32.8 | 0.15 (0.13..0.17) | 35.61 (33.79..40.25) | allowed/none 750899 | 0 | 0/5  |
| skewed | 2000 | base | 10 | 2000.0 (2000.0..2000.0) | 0.746 (0.644..0.818) | 1.582 (1.302..2.063) | 2.612 (1.990..3.647) | 121.6 (92.7..130.9) | 0.24 (0.19..0.26) | 0.12 / 0.015 | 31.1 | - | - | - | 0 | 0/10  |
| skewed | 2000 | disabled | 10 | 2000.0 (2000.0..2000.0) | 0.722 (0.663..0.834) | 1.491 (1.357..2.038) | 2.627 (1.814..3.704) | 108.6 (95.3..141.2) | 0.22 (0.19..0.28) | 0.10 / 0.014 | 31.5 | - | - | - | 0 | 0/10  |
| skewed | 2000 | local | 5 | 2000.0 (2000.0..2000.0) | 0.774 (0.683..0.786) | 1.621 (1.388..1.980) | 2.920 (2.155..3.679) | 127.1 (107.8..129.2) | 0.26 (0.22..0.26) | 0.14 / 0.016 | 33.5 | - | - | - | 0 | 0/5  |
| skewed | 2000 | hot | 5 | 2000.0 (2000.0..2000.0) | 0.760 (0.743..0.822) | 1.850 (1.724..2.052) | 3.251 (2.705..3.939) | 194.4 (177.3..215.9) | 0.39 (0.35..0.43) | 0.18 / 0.014 | 32.9 | 0.12 (0.12..0.13) | 30.24 (27.40..31.64) | allowed/none 750896 | 0 | 0/5  |
| skewed | 2000 | many | 5 | 2000.0 (2000.0..2000.0) | 0.761 (0.749..0.777) | 1.807 (1.721..1.968) | 3.011 (2.761..3.658) | 188.2 (173.1..204.2) | 0.38 (0.35..0.41) | 0.19 / 0.011 | 33.8 | 0.13 (0.12..0.14) | 32.47 (28.74..34.06) | allowed/none 750894 | 0 | 0/5  |

| shape | offered rps | gate | base | candidate | delta | verdict | note |
|---|---|---|---|---|---|---|---|
| balanced | 2000 | disabled-path p99 regression <= 5% | 2.74 (1.93..4.27) | 2.84 (2.15..3.95) | +3.4% | **inconclusive** | run-to-run spread (IQR/median) 15% > 10%; paired per repetition (interleaved neighbours): median +1.9%, range -14.5%..+47.7%; bootstrap 90% interval of the median ratio -7.6%..+15.0% |
| balanced | 2000 | disabled-path CPU/request regression <= 5% | 136.11 (126.64..174.80) | 139.39 (126.28..178.32) | +2.4% | **inconclusive** | run-to-run spread (IQR/median) 13% > 10%; paired per repetition (interleaved neighbours): median +2.8%, range -11.1%..+17.1%; bootstrap 90% interval of the median ratio -6.6%..+11.7% |
| balanced | 2000 | added p99 <= 5 ms (hot vs disabled) | 2.84 (2.15..3.95) | 4.05 (2.75..4.95) | +1.22 ms | **pass** | worst pairing (max candidate - min disabled) 2.80 ms |
| balanced | 2000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 2000 | added p99 <= 5 ms (many vs disabled) | 2.84 (2.15..3.95) | 3.90 (3.26..4.46) | +1.07 ms | **pass** | worst pairing (max candidate - min disabled) 2.31 ms |
| balanced | 2000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
| skewed | 2000 | disabled-path p99 regression <= 5% | 2.61 (1.99..3.65) | 2.63 (1.81..3.70) | +0.6% | **inconclusive** | run-to-run spread (IQR/median) 30% > 10%; paired per repetition (interleaved neighbours): median -9.3%, range -24.1%..+15.6%; bootstrap 90% interval of the median ratio -20.9%..+10.3% |
| skewed | 2000 | disabled-path CPU/request regression <= 5% | 121.62 (92.73..130.89) | 108.60 (95.26..141.25) | -10.7% | **inconclusive** | run-to-run spread (IQR/median) 12% > 10%; paired per repetition (interleaved neighbours): median -2.1%, range -15.5%..+9.9%; bootstrap 90% interval of the median ratio -15.4%..+4.2% |
| skewed | 2000 | added p99 <= 5 ms (hot vs disabled) | 2.63 (1.81..3.70) | 3.25 (2.71..3.94) | +0.62 ms | **pass** | worst pairing (max candidate - min disabled) 2.12 ms |
| skewed | 2000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| skewed | 2000 | added p99 <= 5 ms (many vs disabled) | 2.63 (1.81..3.70) | 3.01 (2.76..3.66) | +0.38 ms | **pass** | worst pairing (max candidate - min disabled) 1.84 ms |
| skewed | 2000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
