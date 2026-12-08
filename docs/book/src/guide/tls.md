# Listeners and TLS

This page covers how the gateway accepts client connections (HTTP and HTTPS listeners), how it chooses a certificate for each TLS handshake, how it connects securely to your backends, and how certificates rotate without a restart. You need it whenever the gateway faces clients directly or talks to backends over TLS.

## Listeners

A listener is an address and a protocol. Routes attach to a listener by name.

```yaml
listeners:
  - name: public
    bind: '0.0.0.0:8080'
    protocol: http
  - name: public-tls
    bind: '0.0.0.0:8443'
    protocol: https
    tls:
      certFile: server-chain.pem
      keyFile: server-key.pem
```

| Key | Meaning |
|---|---|
| `name` | Unique identifier used by `routes[].listener`. |
| `bind` | `IP:port` socket address. Port 0 is rejected. IPv6 is written `'[::]:8080'`. |
| `protocol` | `http` (cleartext) or `https` (TLS). `https` requires `tls`, and `http` rejects it. |
| `tls` | Certificates for an `https` listener (below). |
| `maxConnections` | Optional per-listener connection cap. It needs `tenancy` and a dedicated tenant listener, see [Multi-tenancy](multi-tenancy.md). |

Rules to know:

- Two listeners cannot share a port, and a wildcard bind (`0.0.0.0`) conflicts with any specific address on the same port. Validation fails with `listener binding conflicts`.
- The admin API address must not collide with a listener either.
- Listener names, addresses and protocols cannot change on a running gateway. A reload that changes them is refused and the old configuration stays active. Restart the process to change them. Certificate material is the exception (see [Hot certificate reload](#hot-certificate-reload)).
- Plain listeners accept prior-knowledge HTTP/2 (h2c) in addition to HTTP/1.1. HTTPS listeners negotiate HTTP/2 or HTTP/1.1 by ALPN. See [WebSocket and gRPC](websocket-grpc.md).

## Certificates

An HTTPS listener serves one or more certificates. Files are PEM. The certificate file holds the chain, leaf first. The key file holds an unencrypted private key. Each file may be at most 1 MiB.

The simplest form is a single certificate:

```yaml
tls:
  certFile: server-chain.pem
  keyFile: server-key.pem
```

For several names, list them under `certificates`. You can combine the single pair and the list, up to 64 certificates per listener.

```yaml
tls:
  strictSni: false
  certificates:
    - certFile: api-chain.pem
      keyFile: api-key.pem
      hosts: [api.example.com]
    - certFile: wild-chain.pem
      keyFile: wild-key.pem
    - certFile: fallback-chain.pem
      keyFile: fallback-key.pem
      default: true
```

`ferrum check` reads every certificate and key and rejects a configuration where the PEM does not parse, the key does not match the leaf, the leaf is outside its validity period, a file is over 1 MiB, or two certificates claim the same name. The error carries a field path such as `listeners[0].tls.certificates[1].keyFile`.

To create a throwaway certificate for testing:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout server-key.pem -out server-chain.pem \
  -subj "/CN=api.example.com" -addext "subjectAltName=DNS:api.example.com"
```

## SNI certificate selection

When a client connects, it usually names the host it wants in the TLS handshake (SNI). The gateway picks the certificate as follows:

1. Each certificate serves a set of names. If you do not write `hosts`, the names are the DNS names in the certificate's subject alternative names (the common name is used only when there are no DNS SANs). If you write `hosts`, each entry must be covered by a SAN.
2. Matching is case-insensitive and ignores one trailing dot. An exact name beats a wildcard.
3. `*.example.com` matches exactly one extra label: `a.example.com` matches, `example.com` and `a.b.example.com` do not.
4. If no name matches, or the client sends no SNI, the gateway serves the default certificate.

The default certificate is, in order: the single `certFile`/`keyFile` pair if present, the entry marked `default: true`, or the first entry. A listener may not have two defaults, and `default: true` cannot be combined with the single pair. A default certificate may have no names, and any other certificate must have at least one.

With `strictSni: true`, a client that sends an SNI name that matches nothing is refused (the handshake aborts with an `unrecognized_name` alert). A client that sends no SNI still receives the default certificate.

> **Note:** SNI selects the certificate only. Request routing uses the HTTP `Host` header (or `:authority` on HTTP/2), not the SNI name. A client can present SNI `a.example.com` and send `Host: b.example.com`. If that matters to you, give each host its own route and do not rely on the certificate for access control.

The TLS policy is fixed: the Mozilla "intermediate" profile (TLS 1.2 and 1.3) with ALPN `h2` and `http/1.1`. There is no setting for protocol versions or ciphers.

Client certificates (mTLS) are not supported on data-plane listeners. Mutual TLS exists only for the [Admin API](admin-api.md).

## A complete HTTPS example

This configuration serves two named certificates plus a fallback, refuses unknown names, redirects cleartext requests to HTTPS and proxies to a backend. It is validated with `ferrum check`.

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: http
    bind: '0.0.0.0:8080'
    protocol: http
  - name: https
    bind: '0.0.0.0:8443'
    protocol: https
    tls:
      strictSni: true
      certificates:
        - certFile: api-chain.pem
          keyFile: api-key.pem
          hosts: [api.example.com]
        - certFile: wild-chain.pem
          keyFile: wild-key.pem
        - certFile: fallback-chain.pem
          keyFile: fallback-key.pem
          default: true
routes:
  - id: to-https
    listener: http
    host: '*'
    pathPrefix: /
    redirect:
      scheme: https
      port: 8443
      statusCode: 301
  - id: api
    listener: https
    host: api.example.com
    pathPrefix: /
    upstream: api
upstreams:
  - id: api
    endpoints:
      - address: '127.0.0.1:9001'
        weight: 1
```

Because the default certificate (`fallback`) has the name `fallback.example.com` and `strictSni` is on, a client asking for `other.example.com` matches the wildcard (`*.example.com`) and is served, while `evil.test` is refused. A client that sends no SNI gets the fallback.

Check the served certificate with:

```sh
openssl s_client -connect 127.0.0.1:8443 -servername api.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -enddate
```

## TLS to upstreams

Set `tls: true` on an upstream to connect to its endpoints over TLS. The gateway always verifies the backend certificate and hostname. There is no option to skip verification.

```yaml
upstreams:
  - id: payments
    tls: true
    tlsName: payments.internal.example.com
    caFile: internal-ca.pem
    endpoints:
      - address: '10.0.4.10:8443'
        weight: 1
```

| Key | Meaning |
|---|---|
| `tls` | Connect with TLS. Default `false`. |
| `tlsName` | Required when `tls` is true. It is the name sent as SNI and the name the certificate must match. Endpoints are IP addresses, so this is where the hostname comes from. It is rejected when `tls` is false. |
| `caFile` | Optional PEM bundle of trusted CA certificates. Without it the host's default trust store is used. It is rejected when `tls` is false. |
| `protocol` | `http1` (default) or `http2`. With TLS, `http2` negotiates h2 by ALPN. |

The CA file is read once when the configuration is validated, and the gateway keeps those bytes, so a replaced file takes effect only on the next reload. Active health probes use the same TLS settings, so an endpoint with a wrong certificate becomes unhealthy rather than serving traffic. Client certificates to the upstream (mTLS to a backend) are not supported.

The gateway does not send `X-Forwarded-*`, `Forwarded` or `X-Real-IP` headers that a client supplied: it strips them before forwarding, so a client cannot spoof them through the gateway.

## Hot certificate reload

You can rotate certificates without restarting the listener or dropping connections.

1. Replace the certificate and key files in place (keep the same paths), or change the paths, `hosts` or `strictSni` in the configuration.
2. Send `SIGHUP` to the process, or apply the configuration through the [Admin API](admin-api.md).

```sh
kill -HUP "$(pgrep -f 'ferrum run')"
```

What to expect:

- The new TLS contexts are built and validated first. If any part fails (unparsable PEM, mismatched key, expired certificate), nothing is applied: the previous routing and the previous certificates stay active. SIGHUP counts the failure in `reload_total{result="failure"}` and prints the reason to stderr. The Admin API answers 422 before it commits anything.
- Connections that are already established keep the session they negotiated. New handshakes use the new certificates.
- TLS 1.2 and 1.3 sessions resume while the certificates are unchanged. After a certificate change, sessions issued before the change are not resumed against the new certificate: those clients perform a full handshake.
- A rollback through the Admin API restores the certificate bytes that were validated for the target revision (as long as they have not expired), not whatever the files on disk contain now. `tests/integration/tls_sni_smoke.py` pins this behavior.
- Routes and certificates are published one after the other, so a handshake in that instant can briefly see new routes with the old certificate.
- Changing a listener's `bind`, `name` or `protocol` is still a restart.

Watch certificate lifetime with the gauge `tls_certificate_expiry_timestamp_seconds{listener}` (the earliest leaf expiry per HTTPS listener, in Unix seconds) and count applied changes with `tls_certificate_reloads_total`. For example, alert when a certificate expires within 14 days:

```text
tls_certificate_expiry_timestamp_seconds - time() < 14 * 86400
```

See [Observability](observability.md) for scrape setup.

## Next steps

- [Routing](routing.md) to attach routes to these listeners
- [Upstreams and load balancing](upstreams.md)
- [Security hardening](../operations/security.md)
