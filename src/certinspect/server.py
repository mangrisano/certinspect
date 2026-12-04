"""Standalone Prometheus HTTP metrics server for ``--serve-metrics``.

Exposes ``/metrics`` (Prometheus text format, with optional gzip), ``/healthz``
(liveness), ``/readyz`` (readiness), and ``/`` over a threaded stdlib HTTP
server with background refresh and stale-while-revalidate caching so
Prometheus scrapes never block on live TLS handshakes.
"""

import gzip
import http.server
import json
import queue
import signal
import socket
import sys
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone

_PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
_CLIENT_SOCKET_TIMEOUT_SECONDS = 10.0
_MAX_CONCURRENT_REQUESTS = 64


def emit_server_log(
    log_format: str,
    level: str,
    event: str,
    message: str,
    **fields: object,
) -> None:
    """Write a server operational log line to stderr in text or JSON format."""
    if log_format == "json":
        record: dict[str, object] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "event": event,
            "message": message,
            **fields,
        }
        print(json.dumps(record, ensure_ascii=False), file=sys.stderr)
        return
    print(message, file=sys.stderr)


_LANDING_PAGE = (
    b"<!doctype html><title>certinspect exporter</title>"
    b"<h1>certinspect metrics exporter</h1>"
    b"<ul>"
    b'<li><a href="/metrics">/metrics</a></li>'
    b'<li><a href="/healthz">/healthz</a></li>'
    b'<li><a href="/readyz">/readyz</a></li>'
    b"</ul>\n"
)


def parse_listen_address(spec: str) -> tuple[str, int]:
    """Parse ``[host]:port``, ``host:port``, ``:port``, or ``port``.

    A bare port or ``:port`` binds ``127.0.0.1`` by default; pass
    ``0.0.0.0:9117`` explicitly to listen on all interfaces. IPv6 literals
    must be enclosed in square brackets (e.g. ``[::1]:9117``).
    Raises ``ValueError`` on malformed input or out-of-range ports.
    """
    raw = spec.strip()
    if not raw:
        raise ValueError("listen address must not be empty")
    if raw.startswith("["):
        host, sep, rest = raw[1:].partition("]")
        if not host or not sep or not rest.startswith(":"):
            raise ValueError(f"invalid IPv6 listen address: {spec!r}")
        port_str = rest[1:]
    elif ":" in raw:
        host, port_str = raw.rsplit(":", 1)
        if ":" in host:
            raise ValueError(f"IPv6 address must be enclosed in brackets: {spec!r}")
        host = host or "127.0.0.1"
    else:
        host, port_str = "127.0.0.1", raw
    try:
        port = int(port_str)
    except ValueError as err:
        raise ValueError(f"invalid port in listen address: {spec!r}") from err
    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range (1-65535): {port}")
    return host, port


def _format_meta_metrics(
    last_success_ts: float, last_duration: float, errors_total: int
) -> str:
    """Format exporter self-observability meta-metrics in Prometheus text format."""
    lines = [
        "# HELP certinspect_scrape_duration_seconds Duration of the last metrics collection in seconds.",
        "# TYPE certinspect_scrape_duration_seconds gauge",
        f"certinspect_scrape_duration_seconds {last_duration:.6f}",
        "# HELP certinspect_last_success_timestamp_seconds Unix timestamp of the last successful metrics collection.",
        "# TYPE certinspect_last_success_timestamp_seconds gauge",
        f"certinspect_last_success_timestamp_seconds {last_success_ts:.3f}",
        "# HELP certinspect_scrape_errors_total Total number of failed metrics collection attempts.",
        "# TYPE certinspect_scrape_errors_total counter",
        f"certinspect_scrape_errors_total {errors_total}",
    ]
    return "\n".join(lines) + "\n"


class MetricsCache:
    """Thread-safe TTL cache with stale-while-revalidate and self-observability."""

    def __init__(
        self,
        collect: Callable[[], str],
        interval: float,
        *,
        log_format: str = "text",
    ) -> None:
        self._collect = collect
        self._interval = interval
        self._log_format = log_format
        self._state_lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._payload: str | None = None
        self._updated_at: float = 0.0
        self._last_success_ts: float = 0.0
        self._last_duration: float = 0.0
        self._errors_total: int = 0
        self._cached_plain: bytes | None = None
        self._cached_gzip: bytes | None = None

    def is_ready(self) -> bool:
        """Return True once at least one metrics collection has succeeded."""
        with self._state_lock:
            return self._payload is not None

    def _run_collect(self, *, raise_on_error: bool) -> bool:
        """Execute the collector under ``_refresh_lock`` (caller must hold it)."""
        started = time.monotonic()
        try:
            payload = self._collect()
        except Exception as err:
            duration = time.monotonic() - started
            with self._state_lock:
                self._last_duration = duration
                self._errors_total += 1
                self._cached_plain = None
                self._cached_gzip = None
            emit_server_log(
                self._log_format,
                "error",
                "metrics_collection_failed",
                f"error: metrics collection failed ({duration:.3f}s): {err}",
                duration_seconds=round(duration, 6),
                error=str(err),
            )
            if raise_on_error:
                raise
            return False
        finished = time.monotonic()
        with self._state_lock:
            self._payload = payload
            self._updated_at = finished
            self._last_success_ts = time.time()
            self._last_duration = finished - started
            self._cached_plain = None
            self._cached_gzip = None
        return True

    def refresh(self, *, raise_on_error: bool = False) -> bool:
        """Run a collection cycle, preserving the last good payload on error."""
        with self._refresh_lock:
            return self._run_collect(raise_on_error=raise_on_error)

    def _snapshot_bytes(self, *, compressed: bool = False) -> bytes:
        with self._state_lock:
            assert self._payload is not None
            if self._cached_plain is None:
                sep = (
                    "" if (not self._payload or self._payload.endswith("\n")) else "\n"
                )
                text = (
                    self._payload
                    + sep
                    + _format_meta_metrics(
                        self._last_success_ts, self._last_duration, self._errors_total
                    )
                )
                self._cached_plain = text.encode("utf-8")
            plain = self._cached_plain
            if not compressed:
                return plain
            if self._cached_gzip is None:
                self._cached_gzip = gzip.compress(plain)
            return self._cached_gzip

    def _ensure_snapshot(self) -> None:
        with self._state_lock:
            has_payload = self._payload is not None
            stale = (not has_payload) or (
                (time.monotonic() - self._updated_at) >= self._interval
            )
        if not stale:
            return
        if not has_payload:
            with self._refresh_lock:
                if not self.is_ready():
                    self._run_collect(raise_on_error=True)
            return
        if self._refresh_lock.acquire(blocking=False):
            try:
                with self._state_lock:
                    still_stale = (
                        time.monotonic() - self._updated_at
                    ) >= self._interval
                if still_stale:
                    self._run_collect(raise_on_error=False)
            finally:
                self._refresh_lock.release()

    def get(self) -> str:
        """Return cached metrics, refreshing when empty or stale.

        If a previous snapshot exists and another refresh is already in flight,
        returns the stale snapshot immediately rather than blocking the scrape.
        If a refresh of a stale snapshot fails, serves the last good snapshot
        while recording the error in ``certinspect_scrape_errors_total``.
        """
        self._ensure_snapshot()
        return self._snapshot_bytes(compressed=False).decode("utf-8")

    def get_bytes(self, *, compressed: bool = False) -> bytes:
        """Return cached UTF-8 (or pre-compressed gzip) metrics payload."""
        self._ensure_snapshot()
        return self._snapshot_bytes(compressed=compressed)


class _Shutdown(BaseException):
    """Raised by the SIGTERM handler to unwind serve_forever() cleanly."""


class _MetricsHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    metrics_cache: MetricsCache

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[http.server.BaseHTTPRequestHandler],
        max_concurrent_requests: int = _MAX_CONCURRENT_REQUESTS,
    ) -> None:
        self._conn_semaphore = threading.BoundedSemaphore(max_concurrent_requests)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: object,
    ) -> None:
        if not self._conn_semaphore.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_semaphore.release()
            raise

    def process_request_thread(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: object,
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()


class _IPv6MetricsHTTPServer(_MetricsHTTPServer):
    address_family = socket.AF_INET6


def _accepts_gzip(header: str | None) -> bool:
    if not header:
        return False
    for part in header.split(","):
        token, _, params = part.partition(";")
        if token.strip().lower() != "gzip":
            continue
        # Respect explicit q=0 rejection per RFC 9110.
        rejected = False
        for param in params.split(";"):
            k, _, v = param.partition("=")
            if k.strip().lower() == "q":
                try:
                    rejected = float(v.strip()) <= 0.0
                except ValueError:
                    rejected = False
        if not rejected:
            return True
    return False


def create_metrics_server(
    listen: str,
    collect: Callable[[], str],
    interval: float = 300.0,
    *,
    log_format: str = "text",
) -> _MetricsHTTPServer:
    """Create (without starting) a ``ThreadingHTTPServer`` serving ``/metrics``."""
    host, port = parse_listen_address(listen)
    cache = MetricsCache(collect, interval, log_format=log_format)

    class _Handler(http.server.BaseHTTPRequestHandler):
        def setup(self) -> None:
            self.request.settimeout(_CLIENT_SOCKET_TIMEOUT_SECONDS)
            super().setup()

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            body: bytes,
            *,
            head_only: bool = False,
            vary_encoding: bool = False,
            content_encoding: str | None = None,
        ) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                if vary_encoding:
                    self.send_header("Vary", "Accept-Encoding")
                if content_encoding:
                    self.send_header("Content-Encoding", content_encoding)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                return

        def _handle_request(self, *, head_only: bool) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send_bytes(
                    200,
                    "text/html; charset=utf-8",
                    _LANDING_PAGE,
                    head_only=head_only,
                )
                return
            if path == "/healthz":
                self._send_bytes(
                    200,
                    "text/plain; charset=utf-8",
                    b"ok\n",
                    head_only=head_only,
                )
                return
            if path == "/readyz":
                if cache.is_ready():
                    self._send_bytes(
                        200,
                        "text/plain; charset=utf-8",
                        b"ok\n",
                        head_only=head_only,
                    )
                else:
                    self._send_bytes(
                        503,
                        "text/plain; charset=utf-8",
                        b"not ready\n",
                        head_only=head_only,
                    )
                return
            if path == "/metrics":
                use_gzip = _accepts_gzip(self.headers.get("Accept-Encoding"))
                try:
                    body = cache.get_bytes(compressed=use_gzip)
                except Exception:
                    self._send_bytes(
                        500,
                        "text/plain; charset=utf-8",
                        b"metrics collection failed\n",
                        head_only=head_only,
                    )
                    return
                self._send_bytes(
                    200,
                    _PROMETHEUS_CONTENT_TYPE,
                    body,
                    head_only=head_only,
                    vary_encoding=True,
                    content_encoding="gzip" if use_gzip else None,
                )
                return
            self._send_bytes(
                404,
                "text/plain; charset=utf-8",
                b"Not Found\n",
                head_only=head_only,
            )

        def do_GET(self) -> None:
            self._handle_request(head_only=False)

        def do_HEAD(self) -> None:
            self._handle_request(head_only=True)

        def log_message(self, format: str, *args: object) -> None:
            return

    server_cls = _IPv6MetricsHTTPServer if ":" in host else _MetricsHTTPServer
    server = server_cls((host, port), _Handler)
    server.metrics_cache = cache
    return server


def serve_metrics(
    listen: str,
    collect: Callable[[], str],
    interval: float = 300.0,
    on_reload: Callable[[], None] | None = None,
    *,
    log_format: str = "text",
) -> None:
    """Start the Prometheus HTTP exporter and block until SIGINT/SIGTERM.

    On POSIX platforms, ``SIGHUP`` invokes ``on_reload`` (if provided) and
    triggers an immediate background refresh without restarting the server.
    """
    server = create_metrics_server(
        listen, collect, interval=interval, log_format=log_format
    )
    host, port = server.server_address[:2]
    host_str = host.decode("ascii", "replace") if isinstance(host, bytes) else host
    display_host = f"[{host_str}]" if ":" in host_str else host_str
    emit_server_log(
        log_format,
        "info",
        "server_started",
        f"certinspect metrics server listening on http://{display_host}:{port}/metrics "
        f"(refresh interval: {interval:g}s)",
        listen=f"{display_host}:{port}",
        interval_seconds=interval,
    )

    cmd_queue: queue.SimpleQueue[str] = queue.SimpleQueue()

    def _refresh_loop() -> None:
        server.metrics_cache.refresh()
        while True:
            try:
                cmd = cmd_queue.get(timeout=interval)
            except queue.Empty:
                server.metrics_cache.refresh()
                continue
            if cmd == "stop":
                break
            if cmd == "reload":
                # Coalesce bursts of SIGHUP signals into a single reload cycle.
                stop_seen = False
                while True:
                    try:
                        extra = cmd_queue.get_nowait()
                    except queue.Empty:
                        break
                    if extra == "stop":
                        stop_seen = True
                if stop_seen:
                    break
                if on_reload is not None:
                    try:
                        on_reload()
                    except Exception as err:
                        emit_server_log(
                            log_format,
                            "error",
                            "reload_failed",
                            f"error: reload failed: {err}",
                            error=str(err),
                        )
                server.metrics_cache.refresh()

    refresher = threading.Thread(
        target=_refresh_loop, name="certinspect-metrics-refresh", daemon=True
    )
    refresher.start()

    prev_sigterm = None
    prev_sighup = None
    if threading.current_thread() is threading.main_thread():

        def _handle_sigterm(_signum: int, _frame: object) -> None:
            raise _Shutdown

        prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
        if hasattr(signal, "SIGHUP"):

            def _handle_sighup(_signum: int, _frame: object) -> None:
                cmd_queue.put_nowait("reload")

            prev_sighup = signal.signal(signal.SIGHUP, _handle_sighup)

    try:
        server.serve_forever()
    except (KeyboardInterrupt, _Shutdown):
        pass
    finally:
        cmd_queue.put_nowait("stop")
        if prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)
        if prev_sighup is not None and hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, prev_sighup)
        server.server_close()
        refresher.join(timeout=2.0)
