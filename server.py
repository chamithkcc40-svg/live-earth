#!/usr/bin/env python3
"""
LIVE EARTH local server + hardened CORS proxy (Python 3 standard library, no pip)

  python3 server.py            ->  http://localhost:8787/

Serves the project folder AND exposes GET /proxy/?url=<encoded> and /proxy/health.
The proxy forwards GETs strictly over HTTPS to an allow-list of public data hosts,
validates redirects against the same allow-list, enforces per-IP rate limiting,
coalesces concurrent requests per URL, caches responses in a bounded LRU cache
with SQLite disk persistence for celestrak.org, falls back to stale cached data
(X-Data-Status: STALE) on upstream errors/429s, and supports gzip compression.
Binds to 127.0.0.1 only (loopback -- not reachable from your network).

Allow-listed hosts and cache TTLs
  api.adsb.lol            5 s   (ADSB.lol v2: CORS-blocked for browsers)
  opendata.adsb.fi        5 s   (adsb.fi open data: no ACAO header)
  api.airplanes.live      5 s   (mirrors adsb.lol schema; may 403 datacenter IPs)
  opensky-network.org    10 s   (states/all, anonymous)
  api.gdeltproject.org  300 s   (currently 404 upstream for /v2/geo -- reported honestly)
  celestrak.org          60 s   (gp.php TLE -- persisted to .live_earth_cache.db)
  eonet.gsfc.nasa.gov    60 s   (NASA EONET v3)
  earthquake.usgs.gov    60 s   (USGS GeoJSON)
  cdn.jsdelivr.net, unpkg.com  600 s (engine/texture mirrors)
"""

from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from typing import Deque, Dict, Optional, Tuple
from urllib import error, parse, request
import gzip
import json
import os
import sqlite3
import ssl
import sys
import threading
import time
import zlib

HOST, PORT = "127.0.0.1", 8787
ROOT = os.path.dirname(os.path.abspath(__file__))

ALLOWED: Dict[str, int] = {  # host -> cache TTL seconds
    "api.adsb.lol": 5,
    "opendata.adsb.fi": 5,
    "api.airplanes.live": 5,
    "opensky-network.org": 10,
    "api.gdeltproject.org": 300,
    "celestrak.org": 60,
    "eonet.gsfc.nasa.gov": 60,
    "earthquake.usgs.gov": 60,
    "cdn.jsdelivr.net": 600,
    "unpkg.com": 600,
}

TIMEOUT_S = 10.0
HOST_TIMEOUTS: Dict[str, float] = {
    "celestrak.org": 30.0,  # CelesTrak is slow; give TLE pulls real time
}
MAX_BODY = 48 * 1024 * 1024
MAX_CACHE_ENTRIES = 500
MAX_REDIRECTS = 5

PERSISTENT_HOSTS = frozenset({"celestrak.org"})
CACHE_DB_FILENAME = ".live_earth_cache.db"
CACHE_DB_PATH = os.path.join(ROOT, CACHE_DB_FILENAME)

RATE_LIMIT_REQUESTS = 120
RATE_LIMIT_WINDOW_S = 60.0
RATE_LIMIT_MAX_IPS = 2048

USER_AGENT = "live-earth-proxy/2.0 (localhost dashboard)"

_NON_COMPRESSIBLE_PREFIXES = (
    "image/",
    "audio/",
    "video/",
    "font/woff",
    "application/gzip",
    "application/x-gzip",
    "application/zip",
    "application/zstd",
    "application/br",
    "application/pdf",
)

_DENIED_STATIC_FILES = frozenset({
    CACHE_DB_FILENAME,
    CACHE_DB_FILENAME + "-wal",
    CACHE_DB_FILENAME + "-shm",
})


class URLValidationError(ValueError):
    """Raised when a target or redirect URL violates proxy security rules."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


class RedirectBlockedError(error.URLError):
    """Raised when an upstream redirect points to a disallowed scheme/host/port."""

    def __init__(self, reason: str, status_code: int = 403):
        super().__init__(reason)
        self.status_code = status_code


@dataclass(frozen=True)
class CacheEntry:
    ts: float
    status: int
    ctype: str
    body: bytes


@dataclass(frozen=True)
class ProxyResponse:
    status: int
    ctype: str
    body: bytes
    cache_state: str  # "HIT", "MISS", "STALE"
    data_status: str  # "FRESH", "STALE"
    cache_age_s: Optional[float] = None
    coalesced: bool = False


def validate_proxy_url(url: str) -> Tuple[str, str]:
    """
    Strictly validate that *url* uses https://, contains no control characters
    or embedded credentials, uses the standard HTTPS port (443), and targets an
    allow-listed host. Returns (normalized_url, host).
    """
    if not url or not isinstance(url, str):
        raise URLValidationError("missing url param", 400)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise URLValidationError("bad url: control characters not allowed", 400)

    try:
        parsed = parse.urlsplit(url)
    except Exception:
        raise URLValidationError("bad url", 400)

    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        raise URLValidationError("only https:// URLs are allowed", 400)

    if parsed.username is not None or parsed.password is not None:
        raise URLValidationError("URL credentials are not allowed", 400)

    host = (parsed.hostname or "").lower()
    if not host:
        raise URLValidationError("bad url: missing host", 400)

    try:
        port = parsed.port
    except ValueError:
        raise URLValidationError("bad url: invalid port", 400)

    if port is not None and port != 443:
        raise URLValidationError("non-standard port not allowed", 403)

    if host not in ALLOWED:
        raise URLValidationError("host not allow-listed: %s" % host, 403)

    return url, host


class AllowListRedirectHandler(request.HTTPRedirectHandler):
    """Custom redirect handler that enforces strict https:// + ALLOWED hosts on every hop."""

    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = parse.urljoin(req.full_url, newurl)
        try:
            validate_proxy_url(target)
        except URLValidationError as exc:
            raise RedirectBlockedError("redirect blocked: %s" % exc, exc.status_code)

        # Count redirects across hops on the request object
        hops = getattr(req, "_live_earth_redirects", 0) + 1
        if hops > self.max_redirections:
            raise RedirectBlockedError("too many redirects", 502)

        new_req = super().redirect_request(req, fp, code, msg, headers, target)
        if new_req is not None:
            new_req._live_earth_redirects = hops
        return new_req


def _build_url_opener() -> request.OpenerDirector:
    ctx = ssl.create_default_context()
    return request.build_opener(
        request.HTTPSHandler(context=ctx),
        AllowListRedirectHandler(),
    )


class RateLimiter:
    """Thread-safe per-IP sliding-window rate limiter."""

    def __init__(self, max_requests: int = RATE_LIMIT_REQUESTS, window_s: float = RATE_LIMIT_WINDOW_S):
        self.max_requests = max_requests
        self.window_s = window_s
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = {}

    def allow(self, ip: str, now: Optional[float] = None) -> Tuple[bool, float]:
        """
        Record a request for *ip*. Returns (allowed, retry_after_seconds).
        """
        ts = time.monotonic() if now is None else now
        cutoff = ts - self.window_s
        with self._lock:
            dq = self._hits.get(ip)
            if dq is None:
                if len(self._hits) >= RATE_LIMIT_MAX_IPS:
                    self._prune_locked(cutoff)
                dq = deque()
                self._hits[ip] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                retry_after = max(0.1, (dq[0] + self.window_s) - ts)
                return False, retry_after
            dq.append(ts)
            return True, 0.0

    def _prune_locked(self, cutoff: float) -> None:
        stale_ips = [ip for ip, dq in self._hits.items() if not dq or dq[-1] <= cutoff]
        for ip in stale_ips:
            del self._hits[ip]
        if len(self._hits) >= RATE_LIMIT_MAX_IPS:
            # Drop oldest tracked IP if still at capacity
            oldest_ip = min(self._hits, key=lambda k: self._hits[k][-1] if self._hits[k] else 0.0)
            del self._hits[oldest_ip]


class ProxyCache:
    """
    Thread-safe bounded LRU cache (OrderedDict, max 500) with SQLite disk
    persistence for celestrak.org responses. Expired entries are retained
    until evicted so stale-while-revalidate fallback can serve them on
    upstream errors or 429 responses.
    """

    def __init__(self, max_entries: int = MAX_CACHE_ENTRIES, db_path: str = CACHE_DB_PATH):
        self.max_entries = max_entries
        self.db_path = db_path
        self._lock = threading.Lock()
        self._mem: "OrderedDict[str, CacheEntry]" = OrderedDict()
        self._db: Optional[sqlite3.Connection] = None
        self._init_db()
        self._warm_from_db()

    def _init_db(self) -> None:
        try:
            conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=5.0)
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache (
                    url    TEXT PRIMARY KEY,
                    ts     REAL NOT NULL,
                    status INTEGER NOT NULL,
                    ctype  TEXT NOT NULL,
                    body   BLOB NOT NULL
                )
                """
            )
            conn.commit()
            self._db = conn
        except sqlite3.Error as exc:
            sys.stderr.write("[server] sqlite cache init warning: %s\n" % exc)
            self._db = None

    def _warm_from_db(self) -> None:
        if self._db is None:
            return
        try:
            cur = self._db.execute(
                "SELECT url, ts, status, ctype, body FROM cache ORDER BY ts DESC LIMIT ?",
                (self.max_entries,),
            )
            rows = cur.fetchall()
            with self._lock:
                for url, ts, status, ctype, body in reversed(rows):
                    self._mem[url] = CacheEntry(
                        ts=float(ts),
                        status=int(status),
                        ctype=str(ctype),
                        body=bytes(body),
                    )
        except sqlite3.Error as exc:
            sys.stderr.write("[server] sqlite cache warm warning: %s\n" % exc)

    def get(self, url: str, host: str, ttl: float, now: Optional[float] = None) -> Tuple[Optional[CacheEntry], bool]:
        """
        Look up *url*. Returns (entry_or_none, is_fresh).
        Expired entries are NOT deleted so they remain available for stale fallback.
        """
        ts_now = time.time() if now is None else now
        with self._lock:
            entry = self._mem.get(url)
            if entry is not None:
                self._mem.move_to_end(url)
                return entry, (ts_now - entry.ts) < ttl

            if host in PERSISTENT_HOSTS and self._db is not None:
                entry = self._read_db_locked(url)
                if entry is not None:
                    self._insert_mem_locked(url, entry)
                    return entry, (ts_now - entry.ts) < ttl

        return None, False

    def put(self, url: str, host: str, entry: CacheEntry) -> None:
        with self._lock:
            self._insert_mem_locked(url, entry)
            if host in PERSISTENT_HOSTS and entry.status == 200 and self._db is not None:
                self._write_db_locked(url, entry)

    def _insert_mem_locked(self, url: str, entry: CacheEntry) -> None:
        self._mem[url] = entry
        self._mem.move_to_end(url)
        while len(self._mem) > self.max_entries:
            self._mem.popitem(last=False)

    def _read_db_locked(self, url: str) -> Optional[CacheEntry]:
        if self._db is None:
            return None
        try:
            row = self._db.execute(
                "SELECT ts, status, ctype, body FROM cache WHERE url = ?",
                (url,),
            ).fetchone()
            if row is None:
                return None
            return CacheEntry(ts=float(row[0]), status=int(row[1]), ctype=str(row[2]), body=bytes(row[3]))
        except sqlite3.Error as exc:
            sys.stderr.write("[server] sqlite cache read warning: %s\n" % exc)
            return None

    def _write_db_locked(self, url: str, entry: CacheEntry) -> None:
        if self._db is None:
            return
        try:
            self._db.execute(
                """
                INSERT INTO cache (url, ts, status, ctype, body)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    ts = excluded.ts,
                    status = excluded.status,
                    ctype = excluded.ctype,
                    body = excluded.body
                """,
                (url, entry.ts, entry.status, entry.ctype, sqlite3.Binary(entry.body)),
            )
            self._db.execute(
                """
                DELETE FROM cache WHERE url NOT IN (
                    SELECT url FROM cache ORDER BY ts DESC LIMIT ?
                )
                """,
                (self.max_entries,),
            )
            self._db.commit()
        except sqlite3.Error as exc:
            sys.stderr.write("[server] sqlite cache write warning: %s\n" % exc)

    def count(self) -> int:
        with self._lock:
            return len(self._mem)

    def persistent_count(self) -> int:
        with self._lock:
            if self._db is None:
                return 0
            try:
                row = self._db.execute("SELECT COUNT(*) FROM cache").fetchone()
                return int(row[0]) if row else 0
            except sqlite3.Error:
                return 0

    def close(self) -> None:
        with self._lock:
            if self._db is not None:
                try:
                    self._db.close()
                except sqlite3.Error:
                    pass
                self._db = None


class _InflightCall:
    __slots__ = ("event", "result")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.result: Optional[ProxyResponse] = None


class ProxyMetrics:
    """Thread-safe metrics tracker for /proxy/health."""

    def __init__(self) -> None:
        self.started_monotonic = time.monotonic()
        self.started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.stale_hits = 0
        self.coalesced = 0
        self.rate_limited = 0
        self.blocked = 0
        self.errors = 0
        self.hosts: Dict[str, dict] = {
            host: {
                "ttl_seconds": ttl,
                "timeout_seconds": HOST_TIMEOUTS.get(host, TIMEOUT_S),
                "status": "idle",
                "requests": 0,
                "hits": 0,
                "misses": 0,
                "stale_hits": 0,
                "errors": 0,
                "last_status": None,
                "last_latency_ms": None,
                "last_success_at": None,
                "last_error": None,
                "last_error_at": None,
            }
            for host, ttl in sorted(ALLOWED.items())
        }

    def record_hit(self, host: str) -> None:
        with self._lock:
            self.hits += 1
            h = self.hosts.get(host)
            if h is not None:
                h["requests"] += 1
                h["hits"] += 1

    def record_coalesced(self, host: str, is_stale: bool) -> None:
        with self._lock:
            self.coalesced += 1
            if is_stale:
                self.stale_hits += 1
            else:
                self.hits += 1
            h = self.hosts.get(host)
            if h is not None:
                h["requests"] += 1
                if is_stale:
                    h["stale_hits"] += 1
                else:
                    h["hits"] += 1

    def record_upstream_success(self, host: str, status: int, latency_ms: float) -> None:
        now = time.time()
        with self._lock:
            self.misses += 1
            h = self.hosts.get(host)
            if h is not None:
                h["requests"] += 1
                h["misses"] += 1
                h["last_status"] = status
                h["last_latency_ms"] = round(latency_ms, 2)
                h["last_success_at"] = round(now, 3)
                h["status"] = "ok"

    def record_stale_fallback(self, host: str, err_msg: str, upstream_status: Optional[int], latency_ms: float) -> None:
        now = time.time()
        with self._lock:
            self.stale_hits += 1
            self.errors += 1
            h = self.hosts.get(host)
            if h is not None:
                h["requests"] += 1
                h["stale_hits"] += 1
                h["errors"] += 1
                h["last_status"] = upstream_status
                h["last_latency_ms"] = round(latency_ms, 2)
                h["last_error"] = err_msg
                h["last_error_at"] = round(now, 3)
                h["status"] = "degraded"

    def record_upstream_error(self, host: str, err_msg: str, upstream_status: Optional[int], latency_ms: float) -> None:
        now = time.time()
        with self._lock:
            self.misses += 1
            self.errors += 1
            h = self.hosts.get(host)
            if h is not None:
                h["requests"] += 1
                h["misses"] += 1
                h["errors"] += 1
                h["last_status"] = upstream_status
                h["last_latency_ms"] = round(latency_ms, 2)
                h["last_error"] = err_msg
                h["last_error_at"] = round(now, 3)
                h["status"] = "error"

    def record_rate_limited(self) -> None:
        with self._lock:
            self.rate_limited += 1

    def record_blocked(self) -> None:
        with self._lock:
            self.blocked += 1

    def snapshot(self, cache: ProxyCache) -> dict:
        uptime_s = round(time.monotonic() - self.started_monotonic, 2)
        entries = cache.count()
        persistent_entries = cache.persistent_count()
        with self._lock:
            total_served = self.hits + self.misses + self.stale_hits
            hit_rate = round((self.hits + self.stale_hits) / total_served, 4) if total_served else 0.0
            return {
                "ok": True,
                "uptime_seconds": uptime_s,
                "started_at": self.started_at,
                "allowed": sorted(ALLOWED),
                "cache_entries": entries,
                "cache": {
                    "entries": entries,
                    "max_entries": cache.max_entries,
                    "sqlite_persistent_entries": persistent_entries,
                    "hits": self.hits,
                    "misses": self.misses,
                    "stale_hits": self.stale_hits,
                    "coalesced": self.coalesced,
                    "hit_rate": hit_rate,
                },
                "requests": {
                    "total": total_served + self.rate_limited + self.blocked,
                    "rate_limited": self.rate_limited,
                    "blocked": self.blocked,
                    "errors": self.errors,
                },
                "hosts": {host: dict(info) for host, info in self.hosts.items()},
            }


def _read_bounded_body(resp, max_bytes: int) -> Tuple[Optional[bytes], bool]:
    """
    Read response body up to *max_bytes*, transparently decompressing gzipped
    upstream payloads while guarding against gzip bombs.
    Returns (body_bytes_or_none, exceeded_limit).
    """
    encoding = (resp.headers.get("Content-Encoding") or "").strip().lower()
    if encoding == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        chunks = []
        total = 0
        while True:
            raw = resp.read(65536)
            if not raw:
                break
            out = decompressor.decompress(raw, max_bytes - total + 1)
            total += len(out)
            if total > max_bytes or decompressor.unconsumed_tail:
                return None, True
            chunks.append(out)
        tail = decompressor.flush()
        total += len(tail)
        if total > max_bytes:
            return None, True
        chunks.append(tail)
        return b"".join(chunks), False

    body = resp.read(max_bytes + 1)
    if len(body) > max_bytes:
        return None, True
    return body, False


def _client_accepts_gzip(accept_encoding: Optional[str]) -> bool:
    """Return True if Accept-Encoding permits gzip (respecting q=0 exclusions)."""
    if not accept_encoding:
        return False
    for part in accept_encoding.split(","):
        tokens = [t.strip().lower() for t in part.split(";") if t.strip()]
        if not tokens:
            continue
        coding = tokens[0]
        if coding not in ("gzip", "*"):
            continue
        q_val = 1.0
        for param in tokens[1:]:
            if param.startswith("q="):
                try:
                    q_val = float(param[2:])
                except ValueError:
                    q_val = 0.0
        if q_val > 0.0:
            return True
        if coding == "gzip" and q_val == 0.0:
            return False
    return False


def _is_compressible(ctype: str, body: bytes) -> bool:
    if not body:
        return False
    # Already gzipped magic bytes
    if len(body) >= 2 and body[:2] == b"\x1f\x8b":
        return False
    mime = ctype.split(";", 1)[0].strip().lower()
    return not any(mime.startswith(prefix) for prefix in _NON_COMPRESSIBLE_PREFIXES)


class ProxyEngine:
    """Coordinates LRU+SQLite caching, per-URL coalescing, stale fallback, and metrics."""

    def __init__(
        self,
        cache: Optional[ProxyCache] = None,
        metrics: Optional[ProxyMetrics] = None,
        rate_limiter: Optional[RateLimiter] = None,
        opener: Optional[request.OpenerDirector] = None,
    ) -> None:
        self.cache = cache if cache is not None else ProxyCache()
        self.metrics = metrics if metrics is not None else ProxyMetrics()
        self.rate_limiter = rate_limiter if rate_limiter is not None else RateLimiter()
        self.opener = opener if opener is not None else _build_url_opener()
        self._inflight_lock = threading.Lock()
        self._inflight: Dict[str, _InflightCall] = {}

    def fetch(self, url: str, host: str, ttl: float) -> ProxyResponse:
        # 1. Fast path: fresh cache hit
        cached, is_fresh = self.cache.get(url, host, ttl)
        if cached is not None and is_fresh:
            self.metrics.record_hit(host)
            return ProxyResponse(
                status=cached.status,
                ctype=cached.ctype,
                body=cached.body,
                cache_state="HIT",
                data_status="FRESH",
                cache_age_s=max(0.0, time.time() - cached.ts),
            )

        # 2. Per-URL request coalescing (singleflight via threading.Event)
        with self._inflight_lock:
            inflight = self._inflight.get(url)
            if inflight is None:
                inflight = _InflightCall()
                self._inflight[url] = inflight
                is_leader = True
            else:
                is_leader = False

        if not is_leader:
            wait_timeout = HOST_TIMEOUTS.get(host, TIMEOUT_S) + 5.0
            signaled = inflight.event.wait(timeout=wait_timeout)
            if signaled and inflight.result is not None:
                res = inflight.result
                is_stale = res.data_status == "STALE"
                self.metrics.record_coalesced(host, is_stale=is_stale)
                return ProxyResponse(
                    status=res.status,
                    ctype=res.ctype,
                    body=res.body,
                    cache_state="STALE" if is_stale else "HIT",
                    data_status=res.data_status,
                    cache_age_s=res.cache_age_s,
                    coalesced=True,
                )
            # Timed out waiting for leader: fall back to stale if available
            if cached is not None and cached.status == 200:
                self.metrics.record_coalesced(host, is_stale=True)
                return ProxyResponse(
                    status=cached.status,
                    ctype=cached.ctype,
                    body=cached.body,
                    cache_state="STALE",
                    data_status="STALE",
                    cache_age_s=max(0.0, time.time() - cached.ts),
                    coalesced=True,
                )
            return ProxyResponse(
                status=504,
                ctype="application/json",
                body=json.dumps({"error": "upstream coalesced wait timeout"}).encode(),
                cache_state="MISS",
                data_status="FRESH",
            )

        # 3. Leader executes upstream fetch and broadcasts result to waiters
        result: Optional[ProxyResponse] = None
        try:
            result = self._fetch_upstream(url, host, cached)
            return result
        finally:
            inflight.result = result
            with self._inflight_lock:
                if self._inflight.get(url) is inflight:
                    del self._inflight[url]
            inflight.event.set()

    def _fetch_upstream(self, url: str, host: str, stale_entry: Optional[CacheEntry]) -> ProxyResponse:
        req = request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept-Encoding": "gzip",
            },
        )
        timeout = HOST_TIMEOUTS.get(host, TIMEOUT_S)
        t0 = time.monotonic()

        try:
            with self.opener.open(req, timeout=timeout) as resp:
                body, too_large = _read_bounded_body(resp, MAX_BODY)
                latency_ms = (time.monotonic() - t0) * 1000.0
                if too_large or body is None:
                    self.metrics.record_upstream_error(host, "upstream body too large", 413, latency_ms)
                    return ProxyResponse(
                        status=413,
                        ctype="text/plain",
                        body=b"upstream body too large",
                        cache_state="MISS",
                        data_status="FRESH",
                    )
                status = resp.status
                ctype = resp.headers.get("Content-Type", "application/octet-stream")

            if status == 200:
                entry = CacheEntry(ts=time.time(), status=status, ctype=ctype, body=body)
                self.cache.put(url, host, entry)
                self.metrics.record_upstream_success(host, status, latency_ms)
                return ProxyResponse(
                    status=status,
                    ctype=ctype,
                    body=body,
                    cache_state="MISS",
                    data_status="FRESH",
                    cache_age_s=0.0,
                )

            # Non-200 non-exception response (rare with urllib, but handle defensively)
            if (status == 429 or status >= 500) and stale_entry is not None and stale_entry.status == 200:
                self.metrics.record_stale_fallback(host, "HTTP %d" % status, status, latency_ms)
                return self._make_stale_response(stale_entry)

            self.metrics.record_upstream_error(host, "HTTP %d" % status, status, latency_ms)
            return ProxyResponse(
                status=status,
                ctype=ctype,
                body=body,
                cache_state="MISS",
                data_status="FRESH",
            )

        except RedirectBlockedError as exc:
            latency_ms = (time.monotonic() - t0) * 1000.0
            self.metrics.record_blocked()
            self.metrics.record_upstream_error(host, str(exc.reason), exc.status_code, latency_ms)
            return ProxyResponse(
                status=exc.status_code,
                ctype="application/json",
                body=json.dumps({"error": str(exc.reason)}).encode(),
                cache_state="MISS",
                data_status="FRESH",
            )

        except error.HTTPError as exc:
            latency_ms = (time.monotonic() - t0) * 1000.0
            if exc.code == 404 and "gdelt" in url:
                # GDELT geo is down upstream for everyone; 404 is the truth
                body = b'{"features":[]}'
                entry = CacheEntry(ts=time.time(), status=404, ctype="application/json", body=body)
                self.cache.put(url, host, entry)
                self.metrics.record_upstream_success(host, 404, latency_ms)
                return ProxyResponse(
                    status=404,
                    ctype="application/json",
                    body=body,
                    cache_state="MISS",
                    data_status="FRESH",
                    cache_age_s=0.0,
                )

            if (exc.code == 429 or exc.code >= 500) and stale_entry is not None and stale_entry.status == 200:
                self.metrics.record_stale_fallback(host, "HTTP %d" % exc.code, exc.code, latency_ms)
                return self._make_stale_response(stale_entry)

            ctype = exc.headers.get("Content-Type", "application/json") if exc.headers else "application/json"
            try:
                err_body = exc.read(1024 * 1024) if exc.fp else b""
            except Exception:
                err_body = b""
            self.metrics.record_upstream_error(host, "HTTP %d" % exc.code, exc.code, latency_ms)
            return ProxyResponse(
                status=exc.code,
                ctype=ctype,
                body=err_body,
                cache_state="MISS",
                data_status="FRESH",
            )

        except Exception as exc:
            latency_ms = (time.monotonic() - t0) * 1000.0
            err_name = type(exc).__name__
            if stale_entry is not None and stale_entry.status == 200:
                self.metrics.record_stale_fallback(host, "upstream unreachable: %s" % err_name, None, latency_ms)
                return self._make_stale_response(stale_entry)

            self.metrics.record_upstream_error(host, "upstream unreachable: %s" % err_name, 502, latency_ms)
            return ProxyResponse(
                status=502,
                ctype="application/json",
                body=json.dumps({"error": "upstream unreachable: %s" % err_name}).encode(),
                cache_state="MISS",
                data_status="FRESH",
            )

    @staticmethod
    def _make_stale_response(entry: CacheEntry) -> ProxyResponse:
        return ProxyResponse(
            status=entry.status,
            ctype=entry.ctype,
            body=entry.body,
            cache_state="STALE",
            data_status="STALE",
            cache_age_s=max(0.0, time.time() - entry.ts),
        )

    def close(self) -> None:
        self.cache.close()


_engine: Optional[ProxyEngine] = None
_engine_lock = threading.Lock()


def get_engine() -> ProxyEngine:
    global _engine
    if _engine is None:
        with _engine_lock:
            if _engine is None:
                _engine = ProxyEngine()
    return _engine


class LiveEarthHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


class Handler(SimpleHTTPRequestHandler):
    server_version = "LiveEarth/1.0"

    def _get_engine(self) -> ProxyEngine:
        return getattr(self.server, "proxy_engine", None) or get_engine()

    def log_message(self, fmt, *a):  # quieter logs
        if "/proxy" in (a[0] if a else ""):
            sys.stderr.write("[server] %s - %s\n" % (self.address_string(), fmt % a))

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def translate_path(self, path):  # always serve from the folder that contains server.py
        path = parse.unquote(parse.urlsplit(path).path)
        p = os.path.normpath(os.path.join(ROOT, path.lstrip("/")))
        if os.path.basename(p) in _DENIED_STATIC_FILES:
            return os.path.join(ROOT, "__deny__")
        return p if p == ROOT or p.startswith(ROOT + os.sep) else os.path.join(ROOT, "__deny__")

    def do_GET(self):
        parsed = parse.urlsplit(self.path)
        engine = self._get_engine()

        if parsed.path == "/proxy/health":
            return self._json(200, engine.metrics.snapshot(engine.cache))

        if parsed.path in ("/proxy", "/proxy/"):
            client_ip = self.client_address[0] if self.client_address else "unknown"
            allowed, retry_after = engine.rate_limiter.allow(client_ip)
            if not allowed:
                engine.metrics.record_rate_limited()
                return self._json(
                    429,
                    {"error": "rate limit exceeded", "retry_after": round(retry_after, 2)},
                    extra_headers={"Retry-After": str(max(1, int(retry_after + 0.999)))},
                )

            q = parse.parse_qs(parsed.query)
            raw_url = (q.get("url") or [None])[0]
            try:
                url, host = validate_proxy_url(raw_url)
            except URLValidationError as exc:
                engine.metrics.record_blocked()
                return self._json(exc.status_code, {"error": str(exc)})

            resp = engine.fetch(url, host, ALLOWED[host])
            extra_headers = {
                "X-Proxy-Cache": resp.cache_state,
                "X-Data-Status": resp.data_status,
            }
            if resp.cache_age_s is not None:
                extra_headers["X-Cache-Age"] = str(int(resp.cache_age_s))
            if resp.coalesced:
                extra_headers["X-Proxy-Coalesced"] = "1"
            return self._send_payload(resp.status, resp.ctype, resp.body, extra_headers=extra_headers)

        if self.path == "/":
            self.path = "/index.html"
        return super().do_GET()

    def _send_payload(
        self,
        code: int,
        ctype: str,
        body: bytes,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        accept_enc = self.headers.get("Accept-Encoding") if self.headers else None
        use_gzip = _client_accepts_gzip(accept_enc) and _is_compressible(ctype, body)
        payload = gzip.compress(body, compresslevel=6) if use_gzip else body

        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, code: int, obj: dict, extra_headers: Optional[Dict[str, str]] = None) -> None:
        body = json.dumps(obj).encode("utf-8")
        self._send_payload(code, "application/json", body, extra_headers=extra_headers)


def main():
    os.chdir(ROOT)
    engine = get_engine()
    srv = LiveEarthHTTPServer((HOST, PORT), Handler)
    srv.proxy_engine = engine
    print("LIVE EARTH local server  ->  http://localhost:%d/" % PORT)
    print("proxy: http://localhost:%d/proxy/?url=<encoded>  (https:// allow-listed hosts only)" % PORT)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        srv.server_close()
        engine.close()


if __name__ == "__main__":
    main()