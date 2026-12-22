_INDICATIVE, NON-AUTHORITATIVE: one 4-vCPU Linux VM; the generator, the gateways, the upstream and Redis (TLS, loopback) share the host (pinned CPU sets), so Redis is 'in the same zone' only in the sense of the same host. Not a capacity claim for separate hosts._

- `sweep`: sweep 2026-12-20T20:36:27+00:00, harness 9628a170733f dirty=True, binaries cand `bc838832c1f0`, cpusets {'loadgen': '0', 'upstream': '1', 'gateways': '2,3', 'redis': '2,3'}, warm-up 5 s, window 25 s (incl. warm-up)

| shape | offered rps | mode | runs | achieved rps | p50 ms | p95 ms | p99 ms median (min..max) | gw CPU us/req | gw cores | host busy / steal | gw RSS MiB (peak) | Redis CPU | evalsha us/call | FR-19 outcomes (all runs) | errors (all runs) | flagged runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| balanced | 2000 | disabled | 3 | 1999.9 (1999.8..2000.0) | 0.679 (0.663..0.740) | 1.341 (1.333..1.373) | 1.808 (1.657..2.073) | 111.2 (101.8..114.5) | 0.22 (0.20..0.23) | 0.13 / 0.005 | 30.3 | - | - | - | 0 | 0/3  |
| balanced | 2000 | hot | 3 | 2000.0 (2000.0..2000.0) | 0.702 (0.701..0.791) | 1.698 (1.632..1.734) | 2.468 (1.917..2.845) | 223.1 (209.9..240.6) | 0.45 (0.42..0.48) | 0.20 / 0.010 | 31.9 | 0.13 (0.12..0.13) | 29.92 (28.41..31.37) | allowed/none 150180 | 0 | 0/3  |
| balanced | 2000 | many | 3 | 2000.0 (2000.0..2000.0) | 0.740 (0.696..0.872) | 1.738 (1.701..2.229) | 2.969 (2.519..3.905) | 234.5 (223.2..293.7) | 0.47 (0.45..0.59) | 0.22 / 0.010 | 32.5 | 0.15 (0.13..0.17) | 37.34 (32.05..42.45) | allowed/none 150180 | 0 | 0/3  |
| balanced | 4000 | disabled | 3 | 4000.0 (4000.0..4000.0) | 0.599 (0.553..0.610) | 1.395 (1.386..1.544) | 1.917 (1.913..2.637) | 98.3 (91.8..121.5) | 0.39 (0.37..0.49) | 0.18 / 0.009 | 30.5 | - | - | - | 0 | 0/3  |
| balanced | 4000 | hot | 3 | 4000.0 (3999.9..4000.0) | 0.580 (0.576..0.605) | 1.024 (0.986..1.299) | 2.436 (2.298..2.704) | 190.7 (187.4..194.0) | 0.76 (0.75..0.78) | 0.34 / 0.008 | 32.1 | 0.23 (0.23..0.23) | 27.32 (27.02..28.43) | allowed/none 300359 | 0 | 0/3  |
| balanced | 4000 | many | 3 | 3999.9 (3999.9..4000.0) | 0.668 (0.562..0.686) | 1.422 (0.866..1.890) | 3.048 (1.787..3.975) | 198.4 (187.8..204.8) | 0.79 (0.75..0.82) | 0.37 / 0.014 | 32.6 | 0.23 (0.23..0.24) | 29.68 (28.32..29.78) | allowed/none 300358 | 0 | 0/3  |
| balanced | 6000 | disabled | 3 | 5999.9 (5999.9..5999.9) | 0.669 (0.662..0.704) | 1.402 (1.362..1.969) | 2.283 (1.670..3.695) | 91.1 (86.0..114.3) | 0.55 (0.52..0.69) | 0.25 / 0.009 | 30.6 | - | - | - | 0 | 0/3  |
| balanced | 6000 | hot | 3 | 5999.9 (5999.9..6000.0) | 0.654 (0.618..0.702) | 1.478 (1.316..1.877) | 3.058 (2.496..3.722) | 177.3 (175.5..180.2) | 1.06 (1.05..1.08) | 0.48 / 0.010 | 32.4 | 0.27 (0.27..0.28) | 25.10 (24.52..26.64) | allowed/none 450538 | 0 | 0/3  |
| balanced | 6000 | many | 3 | 5999.9 (5999.9..6000.0) | 0.710 (0.613..0.970) | 1.555 (1.133..2.773) | 3.057 (1.870..5.813) | 181.5 (175.7..198.2) | 1.09 (1.05..1.19) | 0.50 / 0.010 | 32.9 | 0.29 (0.28..0.30) | 27.93 (26.24..29.28) | allowed/none 450537 | 0 | 0/3  |
| balanced | 8000 | disabled | 3 | 7999.8 (7999.8..7999.9) | 0.587 (0.583..0.600) | 1.383 (1.334..1.610) | 1.861 (1.563..3.338) | 78.3 (74.0..90.7) | 0.63 (0.59..0.73) | 0.30 / 0.006 | 30.6 | - | - | - | 0 | 0/3  |
| balanced | 8000 | hot | 3 | 7999.9 (7999.9..8000.0) | 0.652 (0.574..0.659) | 1.157 (1.149..1.180) | 2.045 (2.030..2.356) | 153.4 (142.7..153.6) | 1.23 (1.14..1.23) | 0.55 / 0.004 | 32.3 | 0.30 (0.30..0.31) | 21.70 (21.49..21.79) | allowed/none 600718 | 0 | 0/3  |
| balanced | 8000 | many | 3 | 8000.0 (7999.9..8000.0) | 0.651 (0.618..0.660) | 1.298 (1.112..1.347) | 2.507 (1.756..2.917) | 150.6 (144.1..153.9) | 1.21 (1.16..1.23) | 0.55 / 0.006 | 33.0 | 0.32 (0.31..0.32) | 23.17 (23.08..24.61) | allowed/none 600719 | 0 | 0/3  |
| balanced | 10000 | disabled | 3 | 9999.9 (9999.8..9999.9) | 0.454 (0.382..0.461) | 1.366 (1.356..1.379) | 1.739 (1.703..1.791) | 73.3 (72.7..84.5) | 0.73 (0.73..0.85) | 0.35 / 0.005 | 30.5 | - | - | - | 0 | 0/3  |
| balanced | 10000 | hot | 3 | 9999.9 (9999.9..9999.9) | 0.684 (0.668..0.858) | 1.565 (1.531..2.020) | 2.769 (2.554..3.358) | 129.0 (128.7..133.8) | 1.29 (1.29..1.34) | 0.61 / 0.006 | 32.3 | 0.34 (0.33..0.34) | 19.81 (18.93..20.17) | allowed/none 750898 | 0 | 0/3  |
| balanced | 10000 | many | 3 | 9999.9 (9999.7..9999.9) | 0.764 (0.671..0.834) | 1.536 (1.411..1.751) | 2.486 (2.390..3.190) | 132.3 (127.8..134.2) | 1.32 (1.28..1.34) | 0.61 / 0.005 | 32.9 | 0.34 (0.34..0.35) | 20.90 (19.81..20.96) | allowed/none 750896 | 0 | 0/3  |
| balanced | 12000 | disabled | 3 | 11999.9 (11999.8..12000.0) | 0.565 (0.522..0.644) | 1.483 (1.406..1.966) | 2.334 (1.883..5.028) | 79.8 (66.7..97.3) | 0.96 (0.80..1.17) | 0.49 / 0.009 | 30.6 | - | - | - | 0 | 0/3  |
| balanced | 12000 | hot | 3 | 12000.0 (11999.9..12000.0) | 1.042 (0.998..4.491) | 2.399 (1.981..146.783) | 4.096 (3.378..175.211) | 116.2 (115.9..120.9) | 1.40 (1.39..1.45) | 0.66 / 0.008 | 32.5 | 0.35 (0.35..0.36) | 16.97 (16.55..18.13) | allowed/none 900984 | 0 | 1/3 dispatch_lag_p99 |
| balanced | 12000 | many | 3 | 12000.0 (11999.8..12000.0) | 1.176 (1.048..1.629) | 3.625 (2.144..3.722) | 5.979 (3.665..6.568) | 116.7 (116.3..118.7) | 1.40 (1.40..1.43) | 0.68 / 0.010 | 33.1 | 0.37 (0.36..0.40) | 18.88 (18.11..21.56) | allowed/none 900985 | 0 | 0/3  |
| balanced | 14000 | disabled | 3 | 13999.7 (13999.6..13999.9) | 0.477 (0.474..0.478) | 1.419 (1.415..1.437) | 2.447 (2.043..2.549) | 75.0 (66.9..77.4) | 1.05 (0.94..1.08) | 0.54 / 0.008 | 30.8 | - | - | - | 0 | 0/3  |
| balanced | 14000 | hot | 3 | 13999.8 (13999.6..13999.8) | 1.115 (0.997..1.698) | 2.892 (2.031..4.926) | 4.886 (3.266..16.385) | 101.5 (100.3..102.9) | 1.42 (1.41..1.44) | 0.68 / 0.006 | 32.6 | 0.37 (0.37..0.40) | 15.99 (15.64..17.91) | allowed/none 1051080 | 0 | 1/3 dispatch_lag_p99 |
| balanced | 14000 | many | 3 | 13999.8 (13999.8..14000.0) | 1.218 (1.084..2.817) | 2.965 (2.395..39.180) | 4.346 (3.664..54.315) | 103.2 (100.0..103.9) | 1.45 (1.40..1.46) | 0.69 / 0.005 | 33.3 | 0.39 (0.38..0.39) | 17.29 (16.63..17.60) | allowed/none 1051098 | 0 | 1/3 dispatch_lag_p99 |
| balanced | 16000 | disabled | 3 | 15999.8 (15999.6..16000.0) | 0.443 (0.397..0.581) | 1.343 (1.246..1.904) | 1.913 (1.747..4.247) | 77.9 (65.4..84.7) | 1.25 (1.05..1.36) | 0.64 / 0.004 | 30.9 | - | - | - | 0 | 0/3  |
| balanced | 16000 | hot | 3 | 15999.9 (15999.9..16000.0) | 1.712 (1.371..2.787) | 7.002 (3.033..42.200) | 15.052 (4.754..54.534) | 92.1 (91.6..92.8) | 1.48 (1.47..1.49) | 0.71 / 0.007 | 32.8 | 0.39 (0.39..0.41) | 14.39 (14.33..16.66) | allowed/none 1201273 | 0 | 2/3 dispatch_lag_p99 |
| balanced | 16000 | many | 3 | 15999.6 (15997.7..15999.8) | 1.987 (1.466..491.054) | 210.091 (3.057..746.676) | 275.441 (5.056..807.092) | 89.9 (88.1..92.4) | 1.44 (1.44..1.48) | 0.72 / 0.010 | 33.5 | 0.40 (0.40..0.41) | 16.56 (15.61..17.38) | allowed/none 1201222 | 0 | 2/3 dispatch_lag_p99 |
| balanced | 20000 | disabled | 3 | 19999.5 (19999.5..19999.7) | 0.504 (0.478..0.581) | 1.550 (1.288..1.591) | 3.031 (2.236..3.304) | 63.8 (62.8..66.6) | 1.28 (1.26..1.33) | 0.70 / 0.010 | 31.0 | - | - | - | 0 | 0/3  |
| balanced | 20000 | hot | 3 | 19999.5 (15090.0..19999.5) | 3519.967 (14.192..6859.002) | 4778.950 (790.946..9947.152) | 4872.536 (808.244..10042.068) | 90.6 (76.8..119.3) | 1.47 (1.47..1.51) | 0.77 / 0.013 | 33.3 | 0.39 (0.38..0.41) | 15.18 (13.78..17.60) | allowed/none 1403358 | 0 | 3/3 below_offered dispatch_lag_p99 generator_queue |
| balanced | 20000 | many | 3 | 19999.6 (19999.4..19999.7) | 1909.614 (1620.554..2088.257) | 2615.798 (2139.823..3857.533) | 2747.916 (2168.886..4197.410) | 81.8 (81.1..82.8) | 1.47 (1.45..1.48) | 0.76 / 0.007 | 33.9 | 0.41 (0.41..0.42) | 16.42 (15.23..17.36) | allowed/none 1501583 | 0 | 3/3 dispatch_lag_p99 |

| shape | offered rps | gate | base | candidate | delta | verdict | note |
|---|---|---|---|---|---|---|---|
| balanced | 2000 | added p99 <= 5 ms (hot vs disabled) | 1.81 (1.66..2.07) | 2.47 (1.92..2.85) | +0.66 ms | **pass** | worst pairing (max candidate - min disabled) 1.19 ms |
| balanced | 2000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 2000 | added p99 <= 5 ms (many vs disabled) | 1.81 (1.66..2.07) | 2.97 (2.52..3.90) | +1.16 ms | **pass** | worst pairing (max candidate - min disabled) 2.25 ms |
| balanced | 2000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 4000 | added p99 <= 5 ms (hot vs disabled) | 1.92 (1.91..2.64) | 2.44 (2.30..2.70) | +0.52 ms | **pass** | worst pairing (max candidate - min disabled) 0.79 ms |
| balanced | 4000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 4000 | added p99 <= 5 ms (many vs disabled) | 1.92 (1.91..2.64) | 3.05 (1.79..3.98) | +1.13 ms | **pass** | worst pairing (max candidate - min disabled) 2.06 ms |
| balanced | 4000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 6000 | added p99 <= 5 ms (hot vs disabled) | 2.28 (1.67..3.69) | 3.06 (2.50..3.72) | +0.77 ms | **pass** | worst pairing (max candidate - min disabled) 2.05 ms |
| balanced | 6000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 6000 | added p99 <= 5 ms (many vs disabled) | 2.28 (1.67..3.69) | 3.06 (1.87..5.81) | +0.77 ms | **pass** | worst pairing (max candidate - min disabled) 4.14 ms |
| balanced | 6000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 8000 | added p99 <= 5 ms (hot vs disabled) | 1.86 (1.56..3.34) | 2.04 (2.03..2.36) | +0.18 ms | **pass** | worst pairing (max candidate - min disabled) 0.79 ms |
| balanced | 8000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 8000 | added p99 <= 5 ms (many vs disabled) | 1.86 (1.56..3.34) | 2.51 (1.76..2.92) | +0.65 ms | **pass** | worst pairing (max candidate - min disabled) 1.35 ms |
| balanced | 8000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 10000 | added p99 <= 5 ms (hot vs disabled) | 1.74 (1.70..1.79) | 2.77 (2.55..3.36) | +1.03 ms | **pass** | worst pairing (max candidate - min disabled) 1.66 ms |
| balanced | 10000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 10000 | added p99 <= 5 ms (many vs disabled) | 1.74 (1.70..1.79) | 2.49 (2.39..3.19) | +0.75 ms | **pass** | worst pairing (max candidate - min disabled) 1.49 ms |
| balanced | 10000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 12000 | added p99 <= 5 ms (hot vs disabled) | 2.33 (1.88..5.03) | 4.10 (3.38..175.21) | +1.76 ms | **inconclusive** | worst pairing (max candidate - min disabled) 173.33 ms |
| balanced | 12000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 12000 | added p99 <= 5 ms (many vs disabled) | 2.33 (1.88..5.03) | 5.98 (3.67..6.57) | +3.65 ms | **pass** | worst pairing (max candidate - min disabled) 4.68 ms |
| balanced | 12000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 14000 | added p99 <= 5 ms (hot vs disabled) | 2.45 (2.04..2.55) | 4.89 (3.27..16.39) | +2.44 ms | **inconclusive** | worst pairing (max candidate - min disabled) 14.34 ms |
| balanced | 14000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 14000 | added p99 <= 5 ms (many vs disabled) | 2.45 (2.04..2.55) | 4.35 (3.66..54.31) | +1.90 ms | **inconclusive** | worst pairing (max candidate - min disabled) 52.27 ms |
| balanced | 14000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 16000 | added p99 <= 5 ms (hot vs disabled) | 1.91 (1.75..4.25) | 15.05 (4.75..54.53) | +13.14 ms | **fail** | worst pairing (max candidate - min disabled) 52.79 ms |
| balanced | 16000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 16000 | added p99 <= 5 ms (many vs disabled) | 1.91 (1.75..4.25) | 275.44 (5.06..807.09) | +273.53 ms | **fail** | worst pairing (max candidate - min disabled) 805.35 ms |
| balanced | 16000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 20000 | added p99 <= 5 ms (hot vs disabled) | 3.03 (2.24..3.30) | 4872.54 (808.24..10042.07) | +4869.51 ms | **fail** | worst pairing (max candidate - min disabled) 10039.83 ms |
| balanced | 20000 | zero busy / fail-open / fail-closed (hot) | - | 0 | - | **pass** | all runs, all gateways |
| balanced | 20000 | added p99 <= 5 ms (many vs disabled) | 3.03 (2.24..3.30) | 2747.92 (2168.89..4197.41) | +2744.89 ms | **fail** | worst pairing (max candidate - min disabled) 4195.17 ms |
| balanced | 20000 | zero busy / fail-open / fail-closed (many) | - | 0 | - | **pass** | all runs, all gateways |
