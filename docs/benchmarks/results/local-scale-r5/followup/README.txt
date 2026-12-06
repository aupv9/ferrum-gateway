Follow-up 100k-connection runs, 2026-12-06 (review of round 5). INDICATIVE: one macOS laptop (Apple M4), colima VM 6 vCPU, native arm64; gateway, generator and upstream share it.
Binary: /usr/local/bin/ferrum of image ferrum-gateway:dev (docker id sha256:5a5fd6d13cd1...), binary_sha256 1504d682205b69a6062dc564f52e551db6f0383ea7f17e276da77c726e63b352 (the commit is not implied: working tree on top of a94b32d).
Command: tests/linux/run.sh scale run conns --levels 100000 --rate 5000 --hold 60 [flag]       (name suffix "-seq": --levels 10000,20000,50000,100000)
flag: none = default gateway timeouts and the harness default --touch-idle 10; --touch-idle N; --long-timeouts (header 120 s, keep-alive 300 s, handshake 30 s, no touches).
Files are the unmodified scale.py output (conns.json) copied from target/scale-results/<UTC>/.
