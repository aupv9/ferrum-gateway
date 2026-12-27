# WebSocket and gRPC

This page explains how to proxy WebSocket and gRPC through the gateway, what has been tested, what the limits are and which features are not supported. You need it if any of your services speak WebSocket or gRPC.

The qualification evidence is the integration test file [`crates/ferrum-bin/tests/fr15.rs`](https://github.com/aupv9/ferrum-gateway/blob/main/crates/ferrum-bin/tests/fr15.rs). It starts the real binary against local test servers. The full example is [`config/examples/grpc.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/grpc.yaml).

## What is supported

| Capability | Status |
|---|---|
| gRPC over cleartext HTTP/2 (client h2c to the gateway, h2c to the backend): unary and bidirectional streaming, trailers, status and message, 512 KiB messages with 8 concurrent streams on one connection | Tested |
| gRPC through an HTTPS listener (client negotiates h2 by ALPN) to an h2c backend | Tested |
| WebSocket: text, binary, a 1 MiB message, ping and pong, close; route policies apply to the handshake | Tested |
| gRPC to a backend over TLS (`tls: true` with `protocol: http2`, ALPN h2) | Not tested |
| gRPC-Web | Not supported |
| WebSocket over HTTP/2 (RFC 8441 extended CONNECT) | Not supported |
| Active health probes that use the gRPC health protocol | Not supported (probes are plain `GET` requests) |

## Configuration

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: public
    bind: '0.0.0.0:8080'
    protocol: http
routes:
  - id: greeter
    listener: public
    host: grpc.example.com
    pathPrefix: /helloworld.Greeter
    upstream: greeter
    timeoutMs: 60000
  - id: greeter-updates
    listener: public
    host: grpc.example.com
    path: /helloworld.Greeter/SubscribeGreetings
    upstream: greeter
    timeoutMs: 0
  - id: chat
    listener: public
    host: ws.example.com
    path: /chat
    upstream: chat
    websocket: true
    timeoutMs: 60000
upstreams:
  - id: greeter
    protocol: http2
    endpoints:
      - address: '127.0.0.1:50051'
        weight: 1
  - id: chat
    endpoints:
      - address: '127.0.0.1:9100'
        weight: 1
limits:
  maxHeaderBytes: 32768
  maxBodyBytes: 10485760
  maxInFlight: 10000
```

This is a copy of `config/examples/grpc.yaml` and passes `ferrum check`.

## gRPC

gRPC needs HTTP/2 from the client to the backend.

1. **Client to gateway.** A plain `http` listener accepts HTTP/2 with prior knowledge (h2c), so gRPC clients that connect without TLS work as they are. An `https` listener negotiates h2 through ALPN, so gRPC clients that use TLS work too. See [Listeners and TLS](tls.md).
2. **Gateway to backend.** Set `protocol: http2` on the upstream. Over cleartext the gateway uses prior-knowledge h2c. The default `http1` would send HTTP/1.1 and gRPC fails.
3. **Routing.** gRPC calls are HTTP/2 `POST` requests to `/<package.Service>/<Method>`. Route on that path with no extra feature:
   - `pathPrefix: /helloworld.Greeter` for a whole service,
   - `path: /helloworld.Greeter/SayHello` for one method,
   - optionally `headerMatches` for other metadata.
4. **Timeouts.** `timeoutMs` bounds the whole call, including streams, and defaults to 30 seconds. Set it to your longest expected call, or to `0` for a stream that lasts as long as the client listens: no end-to-end deadline, and each idle gap (no bytes either way) is bounded by 5 minutes.

Test with `grpcurl`:

```sh
grpcurl -plaintext -authority grpc.example.com -proto helloworld.proto \
  -d '{"name":"world"}' localhost:8080 helloworld.Greeter/SayHello
```

What the gateway preserves: `te: trailers`, `grpc-status`, `grpc-message` and custom trailers, and streaming in both directions. Replies on a bidirectional stream arrive while the request stream is still open, so nothing is buffered until the end.

Limits and behavior to know:

- `limits.maxBodyBytes` counts the total of request message bytes over one call, so a long client stream can hit it and receive an error. Raise it for streaming APIs.
- Retries never apply to gRPC calls, because they are `POST` requests. Circuit breakers and health checks still do.
- A health check on a gRPC upstream is an ordinary HTTP `GET` of the configured path. If the backend serves gRPC only, give it a plain HTTP health route, or skip the health check and rely on the circuit breaker.

## WebSocket

WebSocket is opt-in per route. Without `websocket: true` the gateway refuses upgrade requests.

```yaml
routes:
  - id: chat
    listener: public
    host: ws.example.com
    path: /chat
    upstream: chat
    websocket: true
    timeoutMs: 60000
```

Behavior:

- The client request must be one clean HTTP/1.1 `GET` with `Connection: upgrade` and `Upgrade: websocket`. Any other upgrade (including `h2c`) and any upgrade on a route without `websocket: true` is refused with `400`.
- The handshake goes through the route's policies, so authentication and rate limits apply to it. A backend that declines the upgrade has its response passed back to the client.
- After the `101` response the route deadline stops bounding the total connection lifetime. Instead, `timeoutMs` (the time left when the upgrade completed) bounds each idle gap, so an active connection can live for hours while a silent one is closed. Send periodic pings if you need a connection to survive quiet periods longer than that. `backendTimeoutMs` does not apply to an open WebSocket.
- An upgraded connection holds one `limits.maxInFlight` permit for its whole life. A gateway with `maxInFlight: 10000` can hold at most 10,000 requests and WebSocket connections together.
- `limits.maxBodyBytes` does not apply to WebSocket messages. Per-tenant caps exist in multi-tenant mode (`budgets.maxWebsocketConnections`, default 64).
- WebSocket upgrades are never retried and never mirrored.
- The tests use a cleartext listener. WebSocket through an `https` listener is not covered by the qualification tests.

Test with `websocat` or `curl`:

```sh
websocat -H 'Host: ws.example.com' ws://127.0.0.1:8080/chat
```

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| WebSocket handshake returns `400` | The route lacks `websocket: true`, or the client sent a request that is not a clean HTTP/1.1 upgrade. |
| gRPC client reports `unavailable` or a protocol error | The upstream still uses `protocol: http1`, or the backend does not speak h2c. |
| gRPC call ends after 30 seconds | `timeoutMs` is the default 30000. Raise it, or set `0` for a stream. |
| Long upload or stream ends with an error | It exceeded `limits.maxBodyBytes`. |
| WebSocket closes after a quiet period | The idle gap exceeded `timeoutMs`. Send pings or raise it. |

## Next steps

- [Upstreams and load balancing](upstreams.md)
- [Authentication, rate limits and transforms](policies.md) for protecting these routes
