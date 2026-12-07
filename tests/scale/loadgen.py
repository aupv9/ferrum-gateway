#!/usr/bin/env python3
"""Open-loop (constant-rate) HTTP/1.1 load generator with optional connection holding.

Why open loop: requests are scheduled at fixed intended times t_i = start + i/rate and the
latency of each response is measured from its INTENDED send time, not from when the client got
around to sending it. A slow server therefore cannot hide its queueing delay by slowing the
client (coordinated omission, docs/TDD.md section 16). If no idle connection is available when a
request is due it waits in a queue and its latency keeps growing; if the queue overflows the
request is counted as `skipped` (a generator-saturation signal, reported).

Connections: --conns persistent keep-alive connections are opened (ramped), each primed with one
request (the gateway closes connections that send no request header within its header timeout),
then requests rotate FIFO across all idle connections so every connection is used.

HTTP/2 (--h2): the same open-loop scheduling over HTTP/2 (ALPN h2 with --tls, prior-knowledge h2c
without), up to --streams concurrent streams per connection, latency from the intended send time to
END_STREAM of the response. Needs the `h2` package (Debian python3-h2, installed in the scale image);
it is imported only with --h2, so HTTP/1.1 runs stay stdlib only.

Stdlib only for HTTP/1.1 (asyncio Protocol, one event loop per process, --procs processes sharded evenly).
Output: one JSON document on stdout (progress goes to stderr).
"""
import argparse
import asyncio
import gc
import json
import multiprocessing as mp
import os
import resource
import ssl
import sys
import heapq
import time
from array import array
from collections import Counter, deque


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--target", required=True, help="host:port[,port2,...] (connections spread round-robin)")
    p.add_argument("--host-header", default="localhost")
    p.add_argument("--paths", default="/", help="comma separated request paths, rotated")
    p.add_argument("--route-paths", type=int, default=0,
                   help="N>0: ignore --paths and rotate over /svc00000/ .. /svc<N-1>/ (the prefixes common.gateway_config(routes=N) "
                        "creates; N=1 -> /), spreading requests uniformly over the routes")
    p.add_argument("--path-suffix", default="", help="appended to every path (e.g. b1m selects the fixture's 1 MiB body)")
    p.add_argument("--h2", action="store_true", help="speak HTTP/2 (ALPN h2 with --tls, else h2c prior knowledge)")
    p.add_argument("--streams", type=int, default=10, help="--h2: max concurrent streams per connection (also capped by the server's SETTINGS)")
    p.add_argument("--h2-window", type=int, default=1 << 20, help="--h2: initial stream flow-control window in bytes (connection window = 16x)")
    p.add_argument("--conns", type=int, default=100)
    p.add_argument("--rate", type=float, default=0, help="total offered requests/s (0 = hold only)")
    p.add_argument("--duration", type=float, default=30, help="measurement seconds after connect ramp")
    p.add_argument("--warmup", type=float, default=0, help="leading seconds excluded from stats")
    p.add_argument("--procs", type=int, default=0, help="worker processes (0 = CPUs in affinity set)")
    p.add_argument("--tls", action="store_true", help="https, certificate not verified")
    p.add_argument("--reconnect", action="store_true", help="reopen dropped connections")
    p.add_argument("--ramp-rate", type=float, default=4000, help="total new connections/s")
    p.add_argument("--connect-concurrency", type=int, default=512, help="parallel connects per process")
    p.add_argument("--request-timeout", type=float, default=10)
    p.add_argument("--max-queue", type=int, default=50000, help="pending requests per process before skipping")
    p.add_argument("--connect-timeout", type=float, default=30)
    p.add_argument("--no-gc-freeze", action="store_true",
                   help="keep Python's cyclic GC running over the whole connection set (default: gc.collect + gc.freeze "
                        "after the ramp, so a generation-2 pass over ~1e5 transports cannot stall the event loop)")
    p.add_argument("--touch-idle", type=float, default=0,
                   help="send an unmeasured request on any connection idle this many seconds (0 = off); keeps "
                        "connections alive under the gateway's DEFAULT keep-alive budget when the offered rate "
                        "visits each connection less often than that budget")
    p.add_argument("--hold-after", type=float, default=0,
                   help="extra seconds to keep connections open (with traffic if rate>0) after the window")
    return p.parse_args(argv)


def request_paths(a):
    if a.route_paths > 0:
        return ["/"] if a.route_paths == 1 else [f"/svc{k:05d}/" for k in range(a.route_paths)]
    return a.paths.split(",")


class Conn(asyncio.Protocol):
    h2 = False

    def __init__(self, w, prime=False):
        self.w = w
        self.pidx = 0
        self.resp_bytes = 0
        self.tr = None
        self.buf = b""
        self.body_left = -1
        self.status = 0
        self.intended = None
        self.sent = 0.0
        self.prime = prime
        self.dead = False
        self.closing = False
        self.touch = False
        self.last = 0.0

    def connection_made(self, tr):
        self.tr = tr
        so = tr.get_extra_info("ssl_object")
        if so is not None:
            self.w.alpn[so.selected_alpn_protocol() or "none"] += 1

    def data_received(self, data):
        if self.intended is None:
            return  # unsolicited bytes; ignore
        if self.body_left < 0:
            self.buf += data
            i = self.buf.find(b"\r\n\r\n")
            if i < 0:
                if len(self.buf) > 65536:
                    self.w.fail(self, "header_too_large")
                return
            head = self.buf[:i].lower()
            try:
                self.status = int(head[9:12])
            except ValueError:
                self.w.fail(self, "bad_status_line")
                return
            if b"connection: close" in head:
                self.closing = True
            j = head.find(b"content-length:")
            if j < 0:
                self.w.fail(self, "no_content_length")
                return
            k = head.find(b"\r\n", j)
            cl = int(head[j + 15:k if k >= 0 else len(head)])
            self.resp_bytes = cl
            self.body_left = cl - (len(self.buf) - i - 4)
            self.buf = b""
        else:
            self.body_left -= len(data)
        if self.body_left <= 0:
            self.w.done(self)

    def connection_lost(self, exc):
        self.dead = True
        self.w.lost(self, exc)


class H2Conn(asyncio.Protocol):
    """One HTTP/2 client connection (python `h2` state machine). A stream is
    [intended, sent_time, status, body_bytes, kind] with kind 0 = measured request, 1 = prime, 2 = touch."""
    h2 = True

    def __init__(self, w, prime=False):
        self.w = w
        self.tr = None
        self.prime = prime
        self.prime_sent = False
        self.dead = False
        self.closing = False
        self.touch = False
        self.last = 0.0
        self.intended = None
        self.sent = 0.0
        self.streams = {}
        self.goaway = False
        self.refused = False
        self.cap = max(1, w.a.streams)
        self.c = None

    def connection_made(self, tr):
        self.tr = tr
        w = self.w
        so = tr.get_extra_info("ssl_object")
        if so is not None:
            proto = so.selected_alpn_protocol() or "none"
            w.alpn[proto] += 1
            if proto != "h2":
                self.refused = True
                w.kinds["alpn_not_h2"] += 1
                tr.abort()
                return
        self.c = w.h2_connection()
        self.c.initiate_connection()
        self.c.increment_flow_control_window((16 * w.a.h2_window) - 65535)
        tr.write(self.c.data_to_send())

    def capacity(self):
        if self.dead or self.goaway or self.c is None:
            return 0
        return self.cap - len(self.streams)

    def data_received(self, data):
        w = self.w
        try:
            events = self.c.receive_data(data)
        except Exception as e:  # noqa: BLE001 - any h2 protocol violation
            w.h2_errors[type(e).__name__] += 1
            w.fail_h2(self)
            return
        from h2 import events as E
        for ev in events:
            t = type(ev)
            if t is E.ResponseReceived:
                w.frames["headers"] += 1
                st = self.streams.get(ev.stream_id)
                if st:
                    for k, v in ev.headers:
                        if k == ":status":
                            st[2] = int(v)
            elif t is E.DataReceived:
                w.frames["data"] += 1
                st = self.streams.get(ev.stream_id)
                if st:
                    st[3] += len(ev.data)
                self.c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            elif t is E.StreamEnded:
                w.h2_stream_done(self, ev.stream_id)
            elif t is E.StreamReset:
                w.frames["rst_stream"] += 1
                w.h2_stream_reset(self, ev.stream_id)
            elif t is E.RemoteSettingsChanged:
                w.frames["settings"] += 1
                m = self.c.remote_settings.max_concurrent_streams
                w.server_max_streams.add(m)
                self.cap = max(1, min(w.a.streams, m))
            elif t is E.SettingsAcknowledged:
                w.frames["settings_ack"] += 1
            elif t is E.WindowUpdated:
                w.frames["window_update"] += 1
            elif t is E.ConnectionTerminated:
                w.frames["goaway"] += 1
                self.goaway = True
        out = self.c.data_to_send()
        if out and self.tr is not None and not self.tr.is_closing():
            self.tr.write(out)
        if self.goaway and not self.streams and self.tr is not None:
            self.tr.close()

    def connection_lost(self, exc):
        self.dead = True
        self.w.lost(self, exc)


class Worker:
    def __init__(self, a, idx, share, rate, ports, host):
        self.a, self.idx, self.share, self.rate = a, idx, share, rate
        self.ports, self.host = ports, host
        self.loop = None
        self.idle = {}              # insertion-ordered set of idle connections (O(1) removal)
        self.touch_heap = []        # (due, seq, conn): one entry per live connection
        self.touch_seq = 0
        self.touch_gap_max = 0.0    # longest idle time at the moment a connection was touched
        self.stalls = array("f")      # event-loop overshoot samples above 50 ms, seconds
        self.touch_late = 0         # touches issued later than touch_idle + 0.5 s
        self.pending = deque()
        self.busy = set()
        self.conns = set()
        self.alpn = Counter()       # ALPN protocol the gateway selected, per TLS connection
        self.frames = Counter()     # h2 events seen (settings, headers, data, window_update, rst_stream, goaway)
        self.h2_errors = Counter()
        self.server_max_streams = set()
        self.bytes_ok = 0
        self.path_ok = Counter()
        self.lat = array("I")       # microseconds, intended-send to full response
        self.lag = array("I")       # microseconds, intended-send to actual send
        self.prime_lat = array("I")
        self.ok = Counter()         # per second index
        self.err = Counter()
        self.status = Counter()
        self.kinds = Counter()
        self.connect_fail = Counter()
        self.connect_ms = array("f")
        self.sent = self.skipped = self.drops = self.reconnects = self.touches = 0
        self.stopping = False
        self.measuring = False
        self.t_start = 0.0
        self.path_list = [p + a.path_suffix for p in request_paths(a)]
        self.paths = [f"GET {p} HTTP/1.1\r\nHost: {a.host_header}\r\nUser-Agent: ferrum-scale-loadgen\r\n\r\n".encode()
                      for p in self.path_list]
        self.h2_headers = [[(":method", "GET"), (":path", p), (":scheme", "https" if a.tls else "http"),
                            (":authority", a.host_header), ("user-agent", "ferrum-scale-loadgen")]
                           for p in self.path_list]
        self.path_i = idx
        self.ctx = None
        if a.tls:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
            self.ctx.set_alpn_protocols(["h2"] if a.h2 else ["http/1.1"])

    def h2_connection(self):
        import h2.config
        import h2.connection
        import h2.settings
        cfg = h2.config.H2Configuration(client_side=True, header_encoding="utf-8", validate_outbound_headers=False,
                                        normalize_outbound_headers=False)
        c = h2.connection.H2Connection(config=cfg)
        c.local_settings = h2.settings.Settings(client=True, initial_values={
            h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: self.a.h2_window,
            h2.settings.SettingCodes.ENABLE_PUSH: 0,
            h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 100})
        return c

    # request plumbing ------------------------------------------------------------------
    def send(self, conn, intended):
        if conn.h2:
            return self.send_h2(conn, intended)
        now = self.loop.time()
        conn.intended, conn.sent, conn.body_left, conn.buf = intended, now, -1, b""
        self.path_i += 1
        conn.pidx = self.path_i % len(self.paths)
        conn.last = now
        if not conn.prime and not conn.touch:
            self.lag.append(min(int((now - intended) * 1e6), 4_000_000_000))
        self.busy.add(conn)
        self.sent += 1
        conn.tr.write(self.paths[self.path_i % len(self.paths)])

    def send_h2(self, conn, intended):
        now = self.loop.time()
        if conn.touch:
            kind, conn.touch = 2, False
        elif conn.prime and not conn.prime_sent:
            kind, conn.prime_sent = 1, True
        else:
            kind = 0
        if kind == 0:
            self.lag.append(min(int((now - intended) * 1e6), 4_000_000_000))
        self.path_i += 1
        pidx = self.path_i % len(self.h2_headers)
        sid = conn.c.get_next_available_stream_id()
        conn.c.send_headers(sid, self.h2_headers[pidx], end_stream=True)
        conn.tr.write(conn.c.data_to_send())
        conn.streams[sid] = [intended, now, 0, 0, kind, pidx]
        conn.intended, conn.last = intended, now
        self.busy.add(conn)
        self.sent += 1

    def h2_stream_done(self, conn, sid):
        st = conn.streams.pop(sid, None)
        if st is None:
            return
        intended, _, status, nbytes, kind, pidx = st
        now = self.loop.time()
        lat_us = min(int((now - intended) * 1e6), 4_000_000_000)
        conn.last = now
        if not conn.streams:
            self.busy.discard(conn)
            conn.intended = None
        good = 200 <= status < 400
        if kind == 2:
            self.touches += 1
            if not good:
                self.kinds[f"touch_status_{status}"] += 1
        elif kind == 1:
            self.prime_lat.append(lat_us)
            conn.prime = False
            if not good:
                self.kinds[f"prime_status_{status}"] += 1
        elif self.measuring and intended >= self.t_start + self.a.warmup:
            if good:
                self.lat.append(lat_us)
                self.ok[self.second(intended)] += 1
                self.bytes_ok += nbytes
                self.path_ok[pidx] += 1
            else:
                self.status[status] += 1
                self.err[self.second(intended)] += 1
        if conn.goaway or conn.tr is None:
            return
        self.refill_h2(conn)

    def h2_stream_reset(self, conn, sid):
        st = conn.streams.pop(sid, None)
        if st is None:
            return
        if not conn.streams:
            self.busy.discard(conn)
            conn.intended = None
        if st[4] == 0 and self.measuring and st[0] >= self.t_start + self.a.warmup:
            self.kinds["h2_stream_reset"] += 1
            self.err[self.second(self.loop.time())] += 1
        self.refill_h2(conn)

    def refill_h2(self, conn):
        while self.pending and conn.capacity() > 0:
            self.send_h2(conn, self.pending.popleft())
        if conn.capacity() > 0:
            self.idle[conn] = None
        else:
            self.idle.pop(conn, None)

    def fail_h2(self, conn):
        self.kinds["h2_protocol_error"] += 1
        self.err[self.second(self.loop.time())] += 1
        self.busy.discard(conn)
        conn.streams.clear()
        conn.intended = None
        conn.tr.abort()

    def second(self, t):
        return int(t - self.t_start)

    def done(self, conn):
        now = self.loop.time()
        self.busy.discard(conn)
        lat_us = min(int((now - conn.intended) * 1e6), 4_000_000_000)
        conn.last = now
        if conn.touch:
            conn.touch = False
            self.touches += 1
            if not (200 <= conn.status < 400):
                self.kinds[f"touch_status_{conn.status}"] += 1
        elif conn.prime:
            self.prime_lat.append(lat_us)
            conn.prime = False
            if not (200 <= conn.status < 400):
                self.kinds[f"prime_status_{conn.status}"] += 1
        elif self.measuring and conn.intended >= self.t_start + self.a.warmup:
            if 200 <= conn.status < 400:
                self.lat.append(lat_us)
                self.ok[self.second(conn.intended)] += 1
                self.bytes_ok += conn.resp_bytes
                self.path_ok[conn.pidx] += 1
            else:
                self.status[conn.status] += 1
                self.err[self.second(conn.intended)] += 1
        conn.intended = None
        if conn.closing:
            conn.tr.close()
            return
        if self.pending:
            self.send(conn, self.pending.popleft())
        else:
            self.idle[conn] = None

    def fail(self, conn, kind):
        self.kinds[kind] += 1
        self.err[self.second(self.loop.time())] += 1
        self.busy.discard(conn)
        conn.intended = None
        conn.tr.abort()

    def lost(self, conn, exc):
        self.conns.discard(conn)
        if self.stopping:
            return
        self.drops += 1
        if conn.h2 and conn.streams:
            self.busy.discard(conn)
            for st in conn.streams.values():
                if self.measuring and st[4] == 0 and st[0] >= self.t_start + self.a.warmup:
                    self.kinds["conn_lost_midrequest"] += 1
                    self.err[self.second(self.loop.time())] += 1
            conn.streams.clear()
        elif conn in self.busy:
            self.busy.discard(conn)
            if self.measuring and not conn.prime and not conn.touch and conn.intended is not None \
                    and conn.intended >= self.t_start + self.a.warmup:
                self.kinds["conn_lost_midrequest"] += 1
                self.err[self.second(self.loop.time())] += 1
        else:
            self.kinds["conn_dropped_idle"] += 1
        if getattr(conn, "refused", False):
            return
        if self.a.reconnect:
            self.loop.create_task(self.connect_one(self.drops % len(self.ports), count=False))

    # connections -----------------------------------------------------------------------
    async def connect_one(self, port_i, count=True):
        t0 = self.loop.time()
        port = self.ports[port_i % len(self.ports)]
        try:
            _, conn = await asyncio.wait_for(
                self.loop.create_connection(lambda: (H2Conn if self.a.h2 else Conn)(self, prime=True), self.host, port,
                                            ssl=self.ctx, server_hostname=None),
                self.a.connect_timeout)
        except Exception as e:  # noqa: BLE001 - classify any connect failure
            key = type(e).__name__ + (f":{e.errno}" if getattr(e, "errno", None) else "")
            self.connect_fail[key] += 1
            return
        self.connect_ms.append((self.loop.time() - t0) * 1000)
        if getattr(conn, "refused", False):
            self.connect_fail["alpn_not_h2"] += 1
            return
        self.conns.add(conn)
        if self.a.touch_idle > 0:
            self.schedule_touch(conn, self.loop.time() + self.a.touch_idle)
        if not count:
            self.reconnects += 1
        self.send(conn, self.loop.time())  # prime request

    async def connect_all(self):
        sem = asyncio.Semaphore(self.a.connect_concurrency)
        per_proc_ramp = max(1.0, self.a.ramp_rate / self.a.procs)

        async def one(i):
            async with sem:
                await self.connect_one(i)
        tasks, t0 = [], self.loop.time()
        for i in range(self.share):
            tasks.append(self.loop.create_task(one(self.idx + i)))
            if i % 100 == 99:
                # hold the ramp to ~per_proc_ramp connections per second
                lag = t0 + (i + 1) / per_proc_ramp - self.loop.time()
                if lag > 0:
                    await asyncio.sleep(lag)
        await asyncio.gather(*tasks)
        # let prime responses land
        deadline = self.loop.time() + self.a.request_timeout + 1
        while any(c.prime for c in self.conns) and self.loop.time() < deadline:
            await asyncio.sleep(0.05)

    # main loop -------------------------------------------------------------------------
    async def pacer(self, end):
        if self.rate <= 0:
            return
        interval = 1.0 / self.rate
        nxt = self.t_start
        while True:
            now = self.loop.time()
            if now >= end:
                break
            while nxt <= now and nxt < end:
                conn = None
                while self.idle:
                    c = next(iter(self.idle))
                    del self.idle[c]
                    if not c.dead and (not c.h2 or c.capacity() > 0):
                        conn = c
                        break
                if conn is not None:
                    self.send(conn, nxt)
                    if conn.h2 and conn.capacity() > 0:
                        self.idle[conn] = None      # more stream slots: rotate to the back
                elif len(self.pending) < self.a.max_queue:
                    self.pending.append(nxt)
                else:
                    self.skipped += 1
                nxt += interval
            await asyncio.sleep(max(0.0, min(nxt - self.loop.time(), 0.002)))

    async def stall_monitor(self):
        """Measure how late the event loop wakes a 10 ms timer: a generator stall shows up here."""
        while not self.stopping:
            t0 = self.loop.time()
            await asyncio.sleep(0.01)
            over = self.loop.time() - t0 - 0.01
            if over > 0.05:
                self.stalls.append(over)

    def schedule_touch(self, conn, due):
        self.touch_seq += 1
        heapq.heappush(self.touch_heap, (due, self.touch_seq, conn))

    async def toucher(self):
        """Keep otherwise idle connections inside the gateway's keep-alive budget (--touch-idle).

        One deadline per connection (last activity + touch_idle) in a heap, so touches are spread by
        the connections' own activity instead of bursting from a periodic sweep, and the worst idle
        time is touch_idle plus the timer granularity (a few tens of ms), not 1.25 x touch_idle.
        """
        limit = self.a.touch_idle
        heap = self.touch_heap
        while not self.stopping:
            now = self.loop.time()
            handled = 0
            while heap and heap[0][0] <= now and handled < 2000:
                _, _, c = heapq.heappop(heap)
                handled += 1
                if c.dead or c.tr is None or getattr(c, "goaway", False):
                    continue
                due = c.last + limit
                if due > now:
                    self.schedule_touch(c, due)
                elif c.intended is not None:
                    self.schedule_touch(c, now + 1.0)   # request in flight: the sweeper owns it
                else:
                    self.idle.pop(c, None)
                    gap = now - c.last
                    if gap > self.touch_gap_max:
                        self.touch_gap_max = gap
                    if gap > limit + 0.5:
                        self.touch_late += 1
                    c.touch = True
                    self.send(c, now)
                    self.schedule_touch(c, now + limit)
            if handled >= 2000:
                await asyncio.sleep(0)
                continue
            wait = (heap[0][0] - now) if heap else 0.1
            await asyncio.sleep(min(0.05, max(0.005, wait)))

    async def sweeper(self, end):
        while self.loop.time() < end + self.a.request_timeout:
            await asyncio.sleep(0.5)
            now = self.loop.time()
            for c in [c for c in self.busy if c.h2 or now - c.sent > self.a.request_timeout]:
                if c.h2:
                    stale = [st for st in c.streams.values() if now - st[1] > self.a.request_timeout]
                    if not stale:
                        continue
                    self.kinds["timeout"] += len(stale)
                    self.err[self.second(now)] += len(stale) if self.measuring else 0
                    c.streams.clear()
                else:
                    self.kinds["timeout"] += 1
                    self.err[self.second(now)] += 1 if self.measuring else 0
                self.busy.discard(c)
                c.intended = None
                c.tr.abort()

    async def run(self, barrier):
        self.loop = asyncio.get_running_loop()
        touch_task = self.loop.create_task(self.toucher()) if self.a.touch_idle > 0 else None
        stall_task = self.loop.create_task(self.stall_monitor())
        t_connect = self.loop.time()
        await self.connect_all()
        if not self.a.no_gc_freeze:
            gc.collect()
            gc.freeze()
        connect_s = self.loop.time() - t_connect
        established = len(self.conns)
        # synchronise the measurement window across processes
        await self.loop.run_in_executor(None, barrier_wait, barrier, self.a.connect_timeout + 120)
        self.t_start = self.loop.time()
        self.measuring = True
        end = self.t_start + self.a.duration
        cpu0 = time.process_time()
        sweep = self.loop.create_task(self.sweeper(end + self.a.hold_after))
        await self.pacer(end)
        # window over: drain in flight, optionally keep holding
        self.measuring_end = self.loop.time()
        drain_until = self.loop.time() + min(self.a.request_timeout, 5)
        while (self.busy or self.pending) and self.loop.time() < drain_until:
            await asyncio.sleep(0.05)
        self.measuring = False
        held_end = self.measuring_end + self.a.hold_after
        if self.a.hold_after > 0:
            while self.loop.time() < held_end:
                await asyncio.sleep(0.25)
        alive_at_end = len([c for c in self.conns if not c.dead])
        self.stopping = True
        for c in list(self.conns):
            if c.tr:
                c.tr.abort()
        sweep.cancel()
        if touch_task:
            touch_task.cancel()
        stall_task.cancel()
        # requests still pending at the end of the window never got a connection
        unserved = len(self.pending)
        return {
            "established": established, "alive_at_end": alive_at_end, "connect_s": connect_s,
            "connect_fail": dict(self.connect_fail), "connect_ms": self.connect_ms,
            "sent": self.sent, "skipped": self.skipped, "unserved": unserved,
            "drops": self.drops, "reconnects": self.reconnects, "touches": self.touches,
            "lat": self.lat, "lag": self.lag, "prime_lat": self.prime_lat,
            "ok": dict(self.ok), "err": dict(self.err), "status": dict(self.status),
            "stalls": self.stalls, "touch_gap_max": self.touch_gap_max, "touch_late": self.touch_late,
            "kinds": dict(self.kinds), "cpu_s": time.process_time(), "cpu_window_start": cpu0,
            "alpn": dict(self.alpn), "frames": dict(self.frames), "h2_errors": dict(self.h2_errors),
            "server_max_streams": sorted(self.server_max_streams), "bytes_ok": self.bytes_ok,
            "path_ok": dict(self.path_ok), "n_paths": len(self.path_list),
        }


def barrier_wait(barrier, timeout):
    try:
        barrier.wait(timeout)
    except Exception:  # noqa: BLE001 - broken barrier: continue unsynchronised
        pass


def worker_main(a, idx, share, rate, ports, host, barrier, conn):
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    except (ValueError, OSError):
        pass
    result = asyncio.run(Worker(a, idx, share, rate, ports, host).run(barrier))
    conn.send(result)
    conn.close()


def pct(sorted_vals, p):
    if not len(sorted_vals):
        return None
    k = min(len(sorted_vals) - 1, max(0, int(p / 100.0 * len(sorted_vals) + 0.5) - 1))
    return sorted_vals[k]


def lat_stats(arr_us):
    s = sorted(arr_us)
    if not s:
        return {"n": 0}
    f = lambda v: round(v / 1000.0, 3)  # noqa: E731
    return {"n": len(s), "p50": f(pct(s, 50)), "p90": f(pct(s, 90)), "p95": f(pct(s, 95)),
            "p99": f(pct(s, 99)), "p999": f(pct(s, 99.9)), "max": f(s[-1]),
            "mean": round(sum(s) / len(s) / 1000.0, 3)}


def main():
    a = parse_args()
    host_part = a.target.split(",")[0].rsplit(":", 1)[0]
    ports = [int(t.rsplit(":", 1)[1]) for t in a.target.split(",")]
    a.procs = a.procs or max(1, len(os.sched_getaffinity(0)))
    a.procs = max(1, min(a.procs, a.conns))
    shares = [a.conns // a.procs + (1 if i < a.conns % a.procs else 0) for i in range(a.procs)]
    ctx = mp.get_context("fork")
    barrier = ctx.Barrier(a.procs)
    pipes, procs = [], []
    t_wall = time.time()
    off = 0
    for i, share in enumerate(shares):
        parent, child = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=worker_main,
                           args=(a, off, share, a.rate / a.procs, ports, host_part, barrier, child))
        proc.start()
        child.close()
        pipes.append(parent)
        procs.append(proc)
        off += share
    results = []
    for parent, proc in zip(pipes, procs):
        results.append(parent.recv())
        proc.join()
    wall = time.time() - t_wall

    lat, lag, prime, cms = array("I"), array("I"), array("I"), array("f")
    ok, err = Counter(), Counter()
    status, kinds, cfail = Counter(), Counter(), Counter()
    tot = Counter()
    cpu = 0.0
    alpn, frames, h2_errors, bytes_ok = Counter(), Counter(), Counter(), 0
    server_streams, n_paths = set(), 1
    path_ok = Counter()
    stalls = array("f")
    for r in results:
        stalls.extend(r["stalls"])
        lat.extend(r["lat"]); lag.extend(r["lag"]); prime.extend(r["prime_lat"]); cms.extend(r["connect_ms"])
        ok.update(r["ok"]); err.update(r["err"]); status.update(r["status"])
        kinds.update(r["kinds"]); cfail.update(r["connect_fail"])
        for k in ("established", "alive_at_end", "sent", "skipped", "unserved", "drops", "reconnects", "touches"):
            tot[k] += r[k]
        cpu += r["cpu_s"]
        alpn.update(r["alpn"]); frames.update(r["frames"]); h2_errors.update(r["h2_errors"])
        server_streams.update(r["server_max_streams"]); bytes_ok += r["bytes_ok"]
        path_ok.update(r["path_ok"]); n_paths = r["n_paths"]
    window = max(0.001, a.duration - a.warmup)
    n_ok, n_err = len(lat), sum(err.values())
    seconds = max(list(ok) + list(err) + [-1]) + 1
    series = [{"t": s, "ok": ok.get(s, 0), "err": err.get(s, 0)} for s in range(int(a.warmup), seconds)]
    n_cores = len(os.sched_getaffinity(0))
    out = {
        "tool": "tests/scale/loadgen.py (open-loop, latency from intended send time)",
        "params": {k: getattr(a, k) for k in ("target", "paths", "conns", "rate", "duration", "warmup",
                                                "procs", "tls", "reconnect", "hold_after", "host_header", "touch_idle",
                                                "h2", "streams", "h2_window", "route_paths", "path_suffix")},
        "protocol": {
            "mode": "h2" if a.h2 else "http1.1", "tls": bool(a.tls),
            "alpn": dict(alpn), "streams_per_conn_configured": a.streams if a.h2 else 1,
            "server_max_concurrent_streams_seen": sorted(server_streams),
            "frames": dict(frames), "errors": dict(h2_errors),
            "note": "alpn = protocol the gateway selected per TLS connection; frames = HTTP/2 events received from the "
                    "gateway (settings = one SETTINGS frame per connection); h2 without --tls is prior-knowledge h2c",
        },
        "connections": {
            "target": a.conns, "established": tot["established"], "alive_at_end": tot["alive_at_end"],
            "connect_failures": dict(cfail), "dropped_while_open": tot["drops"], "keepalive_touches": tot["touches"],
            "touch_gap_max_s": round(max(r["touch_gap_max"] for r in results), 3),
            "touches_later_than_touch_idle_plus_0.5s": sum(r["touch_late"] for r in results),
            "connect_wall_s_max": round(max(r["connect_s"] for r in results), 2),
            "connect_ms": lat_stats(array("I", [int(x * 1000) for x in cms])),
            "prime_latency_ms": lat_stats(prime),
        },
        "requests": {
            "offered_rps": a.rate, "window_s": window, "sent_total": tot["sent"],
            "ok": n_ok, "errors": n_err, "error_rate": (n_err / (n_ok + n_err)) if (n_ok + n_err) else None,
            "achieved_ok_rps": round(n_ok / window, 1),
            "ok_response_body_bytes": bytes_ok, "achieved_ok_body_MBps": round(bytes_ok / window / 1e6, 2),
            "client_connections_opened": tot["established"] + tot["reconnects"], "client_reconnects": tot["reconnects"],
            "requests_per_client_connection": round(tot["sent"] / max(1, tot["established"] + tot["reconnects"]), 1),
            "per_path_ok": ([path_ok.get(i, 0) for i in range(n_paths)] if 1 < n_paths <= 2000 else None),
            "error_status": {str(k): v for k, v in status.items()}, "error_kinds": dict(kinds),
            "skipped_generator_queue_full": tot["skipped"], "unserved_at_end": tot["unserved"],
        },
        "latency_ms": lat_stats(lat),
        "generator": {
            "dispatch_lag_ms": lat_stats(lag),
            "event_loop_stalls_over_50ms": {"count": len(stalls), "max_ms": round(max(stalls, default=0) * 1000, 1),
                                            "total_s": round(sum(stalls), 2)},
            "cpu_seconds_total": round(cpu, 2), "cores_available": n_cores, "wall_s": round(wall, 2),
            "cpu_utilisation_of_cores": round(cpu / wall / n_cores, 3) if wall else None,
            "note": "dispatch_lag p99 above a few ms or high cpu_utilisation means the generator, not the gateway, is limiting",
        },
        "per_second": series,
    }
    json.dump(out, sys.stdout)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
