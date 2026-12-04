# ADR-005 TLS backend selection

**Status** — OpenSSL selected for the loopback prototype.

Use Pingora's OpenSSL backend with the host's OpenSSL libraries. The spike verifies TLS termination, HTTP/2 via ALPN and upstream certificate chain and hostname verification. Keep host security updates part of dependency review.

The prototype loads PEM files into a static OpenSSL acceptor at startup. Replacing those files takes effect on restart. Dynamic certificate selection and replacement remain open for deployment. See the [F-002 report](../spikes/F-002-pingora.md) for test evidence and platform coverage.
