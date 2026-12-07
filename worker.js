/**
 * Production Cloudflare Worker: CORS & Edge-Caching Proxy
 *
 * Security & operational guarantees:
 *  - Permits only GET and OPTIONS requests (405 for all other methods).
 *  - Exposes GET /health for liveness checks.
 *  - Strictly validates ?url= (https: only, standard port 443 only, no credentials,
 *    no IP literals or private/loopback/link-local addresses, exact allow-listed hostnames).
 *  - Fetches upstream with redirect: "manual" and validates every redirect Location
 *    against the same strict URL & allow-list policy (bounded redirect hops).
 *  - Caches successful upstream responses in caches.default with per-host TTLs and
 *    serves stale cached data with X-Data-Status: STALE when upstream returns
 *    429, 502, 503, 504, or experiences a network/timeout failure.
 *  - Applies Access-Control-Allow-Origin: * and exposes proxy status headers.
 */

const ALLOWED_METHODS = new Set(["GET", "OPTIONS"]);

const ALLOWED_HOST_TTLS = Object.freeze({
  // ADS-B feeds (5 seconds)
  "api.adsb.lol": 5,
  "opendata.adsb.fi": 5,
  "api.airplanes.live": 5,

  // OpenSky Network (10 seconds)
  "opensky-network.org": 10,

  // USGS Earthquakes & NASA EONET (60 seconds)
  "earthquake.usgs.gov": 60,
  "eonet.gsfc.nasa.gov": 60,

  // GDELT Project (300 seconds)
  "api.gdeltproject.org": 300,

  // CelesTrak orbital data (3600 seconds)
  "celestrak.org": 3600,

  // Static CDNs (86400 seconds)
  "cdn.jsdelivr.net": 86400,
  "unpkg.com": 86400,
});

const STALE_FALLBACK_STATUSES = new Set([429, 502, 503, 504]);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

const MAX_URL_LENGTH = 2048;
const MAX_REDIRECTS = 5;
const UPSTREAM_TIMEOUT_MS = 15000;
const MIN_STALE_RETENTION_SECONDS = 3600;
const MAX_STALE_RETENTION_SECONDS = 86400 * 7;

const HOP_BY_HOP_AND_UNSAFE_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "set-cookie",
  "access-control-allow-origin",
  "access-control-allow-methods",
  "access-control-allow-headers",
  "access-control-expose-headers",
  "access-control-allow-credentials",
  "access-control-max-age",
]);

const EXPOSED_CORS_HEADERS = [
  "X-Data-Status",
  "X-Cache-Status",
  "X-Cache-TTL",
  "X-Upstream-Status",
  "Age",
  "Warning",
].join(", ");

const USER_AGENT = "StaticDashboardEdgeProxy/1.0 (+https://workers.cloudflare.com)";

/**
 * Returns base CORS headers applied to every response.
 * @param {string|null} requestedHeaders
 * @returns {Record<string, string>}
 */
function buildCorsHeaders(requestedHeaders = null) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers":
      requestedHeaders && requestedHeaders.trim().length > 0
        ? requestedHeaders
        : "Accept, Content-Type, Origin, X-Requested-With",
    "Access-Control-Expose-Headers": EXPOSED_CORS_HEADERS,
    "Access-Control-Max-Age": "86400",
  };
}

/**
 * Builds a JSON response with CORS and security headers.
 * @param {unknown} payload
 * @param {number} status
 * @param {Record<string, string>} extraHeaders
 * @returns {Response}
 */
function jsonResponse(payload, status = 200, extraHeaders = {}) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...buildCorsHeaders(),
    ...extraHeaders,
  });

  return new Response(JSON.stringify(payload), { status, headers });
}

/**
 * Detects IPv4 literals (standard dotted-quad, shorthand, octal, hex, or integer forms),
 * IPv6 literals, and private/reserved/local hostnames.
 * @param {string} hostname Lowercase hostname from URL.hostname
 * @returns {boolean} True if hostname is an IP literal or private/local host.
 */
function isIpOrPrivateHost(hostname) {
  if (!hostname) return true;

  // Reject IPv6 literals (bracketed or raw colons)
  if (hostname.startsWith("[") || hostname.endsWith("]") || hostname.includes(":")) {
    return true;
  }

  // Reject localhost and local/internal suffixes
  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    hostname.endsWith(".arpa")
  ) {
    return true;
  }

  // Reject pure numeric, hex (0x...), or dotted-numeric IPv4 representations
  if (/^(0x[0-9a-f]+|\d+)$/i.test(hostname)) {
    return true;
  }

  const ipv4Match = hostname.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    return true;
  }

  // Reject non-canonical dotted-numeric encodings (e.g., octal/hex octets)
  const parts = hostname.split(".");
  if (parts.length > 0 && parts.every((part) => /^(0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(part))) {
    return true;
  }

  return false;
}

/**
 * Strictly validates a candidate upstream URL string.
 * @param {string} rawUrl
 * @returns {{ ok: true, url: URL, hostname: string, ttl: number } | { ok: false, status: number, error: string }}
 */
function validateTargetUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    return { ok: false, status: 400, error: "Missing required 'url' query parameter." };
  }

  if (rawUrl.length > MAX_URL_LENGTH) {
    return { ok: false, status: 414, error: "Target URL exceeds maximum allowed length." };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, status: 400, error: "Malformed 'url' query parameter." };
  }

  if (parsed.protocol !== "https:") {
    return { ok: false, status: 400, error: "Only 'https:' URLs are permitted." };
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, status: 400, error: "Credentials in target URL are not permitted." };
  }

  // In WHATWG URL, explicit :443 on https: normalizes to "". Any non-empty port is non-standard.
  if (parsed.port !== "") {
    return { ok: false, status: 400, error: "Non-standard ports are not permitted." };
  }

  const hostname = parsed.hostname.toLowerCase();

  // Reject trailing-dot FQDNs (e.g. "api.adsb.lol.")
  if (hostname.endsWith(".")) {
    return { ok: false, status: 403, error: "Trailing dot hostnames are not permitted." };
  }

  if (isIpOrPrivateHost(hostname)) {
    return { ok: false, status: 403, error: "IP addresses and private hosts are not permitted." };
  }

  if (!Object.prototype.hasOwnProperty.call(ALLOWED_HOST_TTLS, hostname)) {
    return { ok: false, status: 403, error: `Hostname '${hostname}' is not on the allow-list.` };
  }

  return {
    ok: true,
    url: parsed,
    hostname,
    ttl: ALLOWED_HOST_TTLS[hostname],
  };
}

/**
 * Builds sanitized headers for the upstream GET request.
 * @param {Request} incomingRequest
 * @returns {Headers}
 */
function buildUpstreamHeaders(incomingRequest) {
  const headers = new Headers();
  const accept = incomingRequest.headers.get("Accept");
  headers.set("Accept", accept || "*/*");
  headers.set("User-Agent", USER_AGENT);
  return headers;
}

/**
 * Fetches an upstream URL using redirect: "manual" and validates every redirect hop
 * against the exact same URL and hostname allow-list policy.
 * @param {URL} initialUrl
 * @param {Headers} upstreamHeaders
 * @returns {Promise<{ ok: true, response: Response, finalUrl: URL, finalTtl: number } | { ok: false, status: number, error: string, upstreamStatus?: number }>}
 */
async function fetchWithValidatedRedirects(initialUrl, upstreamHeaders) {
  let currentUrl = initialUrl;
  let currentTtl = ALLOWED_HOST_TTLS[initialUrl.hostname.toLowerCase()];

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);

    let response;
    try {
      response = await fetch(currentUrl.href, {
        method: "GET",
        headers: upstreamHeaders,
        redirect: "manual",
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timeoutId);
      const isTimeout = err && err.name === "AbortError";
      return {
        ok: false,
        status: isTimeout ? 504 : 502,
        error: isTimeout ? "Upstream request timed out." : "Upstream fetch failed.",
        upstreamStatus: isTimeout ? 504 : 502,
      };
    } finally {
      clearTimeout(timeoutId);
    }

    if (REDIRECT_STATUSES.has(response.status)) {
      const location = response.headers.get("Location");
      if (!location) {
        return {
          ok: false,
          status: 502,
          error: "Upstream returned a redirect without a Location header.",
          upstreamStatus: response.status,
        };
      }

      if (hop === MAX_REDIRECTS) {
        return {
          ok: false,
          status: 502,
          error: `Upstream exceeded maximum redirect limit (${MAX_REDIRECTS}).`,
          upstreamStatus: 502,
        };
      }

      let resolvedLocation;
      try {
        resolvedLocation = new URL(location, currentUrl).href;
      } catch {
        return {
          ok: false,
          status: 502,
          error: "Upstream returned an invalid redirect Location.",
          upstreamStatus: 502,
        };
      }

      const validation = validateTargetUrl(resolvedLocation);
      if (!validation.ok) {
        return {
          ok: false,
          status: 403,
          error: `Blocked redirect target: ${validation.error}`,
        };
      }

      // Drain redirect body if present so connections are cleanly released
      if (response.body) {
        try {
          await response.body.cancel();
        } catch {
          // Ignore cancellation errors on already-closed bodies
        }
      }

      currentUrl = validation.url;
      currentTtl = validation.ttl;
      continue;
    }

    return {
      ok: true,
      response,
      finalUrl: currentUrl,
      finalTtl: currentTtl,
    };
  }

  return {
    ok: false,
    status: 502,
    error: "Redirect resolution failed.",
    upstreamStatus: 502,
  };
}

/**
 * Copies safe response headers from an upstream or cached response and applies
 * CORS and proxy metadata headers.
 * @param {Headers} sourceHeaders
 * @param {Record<string, string>} overrides
 * @returns {Headers}
 */
function buildClientHeaders(sourceHeaders, overrides = {}) {
  const headers = new Headers();

  for (const [key, value] of sourceHeaders.entries()) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_AND_UNSAFE_HEADERS.has(lower)) continue;
    if (lower.startsWith("x-proxy-internal-")) continue;
    headers.set(key, value);
  }

  for (const [key, value] of Object.entries(buildCorsHeaders())) {
    headers.set(key, value);
  }

  headers.set("X-Content-Type-Options", "nosniff");

  for (const [key, value] of Object.entries(overrides)) {
    headers.set(key, value);
  }

  return headers;
}

/**
 * Calculates how long caches.default should retain an entry so stale fallback
 * remains available after the fresh TTL expires.
 * @param {number} ttlSeconds
 * @returns {number}
 */
function computeStaleRetentionSeconds(ttlSeconds) {
  return Math.min(
    MAX_STALE_RETENTION_SECONDS,
    Math.max(MIN_STALE_RETENTION_SECONDS, ttlSeconds * 10)
  );
}

/**
 * Wraps a cached Response to serve it as stale fallback data.
 * @param {Response} cachedResponse
 * @param {number} ttlSeconds
 * @param {number} ageSeconds
 * @param {number} upstreamStatus
 * @returns {Response}
 */
function buildStaleResponse(cachedResponse, ttlSeconds, ageSeconds, upstreamStatus) {
  const headers = buildClientHeaders(cachedResponse.headers, {
    "Cache-Control": "public, max-age=0, must-revalidate",
    "Age": String(Math.max(0, Math.floor(ageSeconds))),
    "X-Data-Status": "STALE",
    "X-Cache-Status": "STALE",
    "X-Cache-TTL": String(ttlSeconds),
    "X-Upstream-Status": String(upstreamStatus),
    "Warning": '110 - "Response is Stale"',
  });

  return new Response(cachedResponse.body, {
    status: cachedResponse.status,
    statusText: cachedResponse.statusText,
    headers,
  });
}

/**
 * Main Worker fetch handler (ES Module format).
 */
export default {
  /**
   * @param {Request} request
   * @param {Record<string, unknown>} _env
   * @param {ExecutionContext} ctx
   * @returns {Promise<Response>}
   */
  async fetch(request, _env, ctx) {
    const method = request.method.toUpperCase();

    if (!ALLOWED_METHODS.has(method)) {
      return jsonResponse(
        { error: `Method '${method}' is not allowed. Only GET and OPTIONS are supported.` },
        405,
        { Allow: "GET, OPTIONS" }
      );
    }

    if (method === "OPTIONS") {
      const requestedHeaders = request.headers.get("Access-Control-Request-Headers");
      return new Response(null, {
        status: 204,
        headers: new Headers(buildCorsHeaders(requestedHeaders)),
      });
    }

    const requestUrl = new URL(request.url);
    const pathname = requestUrl.pathname;

    // Health endpoint
    if (pathname === "/health" || pathname === "/health/") {
      return jsonResponse(
        {
          status: "ok",
          service: "cloudflare-cors-edge-cache-proxy",
          timestamp: new Date().toISOString(),
          allowedHosts: Object.keys(ALLOWED_HOST_TTLS),
        },
        200
      );
    }

    // Validate ?url= parameter
    const rawTargetUrl = requestUrl.searchParams.get("url");
    if (rawTargetUrl === null) {
      if (pathname !== "/" && pathname !== "/proxy") {
        return jsonResponse({ error: "Not found. Use '/health' or '/?url=<https-url>'." }, 404);
      }
      return jsonResponse({ error: "Missing required 'url' query parameter." }, 400);
    }

    const validation = validateTargetUrl(rawTargetUrl);
    if (!validation.ok) {
      return jsonResponse({ error: validation.error }, validation.status);
    }

    const { url: targetUrl, ttl } = validation;
    const cache = caches.default;
    const cacheKey = new Request(targetUrl.href, { method: "GET" });

    // 1. Check edge cache
    let cachedResponse = null;
    let cachedAgeSeconds = 0;

    try {
      cachedResponse = await cache.match(cacheKey);
    } catch {
      cachedResponse = null;
    }

    if (cachedResponse) {
      const cachedAtMs = Number(cachedResponse.headers.get("X-Proxy-Internal-Cached-At") || "0");
      cachedAgeSeconds = cachedAtMs > 0 ? (Date.now() - cachedAtMs) / 1000 : ttl + 1;

      if (cachedAgeSeconds < ttl) {
        const remainingTtl = Math.max(1, Math.floor(ttl - cachedAgeSeconds));
        const headers = buildClientHeaders(cachedResponse.headers, {
          "Cache-Control": `public, max-age=${remainingTtl}`,
          "Age": String(Math.max(0, Math.floor(cachedAgeSeconds))),
          "X-Data-Status": "FRESH",
          "X-Cache-Status": "HIT",
          "X-Cache-TTL": String(ttl),
        });

        return new Response(cachedResponse.body, {
          status: cachedResponse.status,
          statusText: cachedResponse.statusText,
          headers,
        });
      }
    }

    // 2. Fetch fresh data from upstream (with manual validated redirects)
    const upstreamHeaders = buildUpstreamHeaders(request);
    const upstreamResult = await fetchWithValidatedRedirects(targetUrl, upstreamHeaders);

    if (!upstreamResult.ok) {
      if (
        cachedResponse &&
        upstreamResult.upstreamStatus &&
        STALE_FALLBACK_STATUSES.has(upstreamResult.upstreamStatus)
      ) {
        return buildStaleResponse(
          cachedResponse,
          ttl,
          cachedAgeSeconds,
          upstreamResult.upstreamStatus
        );
      }

      return jsonResponse(
        { error: upstreamResult.error },
        upstreamResult.status,
        { "X-Data-Status": "ERROR" }
      );
    }

    const { response: upstreamResponse, finalTtl } = upstreamResult;
    const effectiveTtl = Math.min(ttl, finalTtl);

    // 3. Serve stale cache if upstream returns 429/502/503/504
    if (STALE_FALLBACK_STATUSES.has(upstreamResponse.status)) {
      if (cachedResponse) {
        if (upstreamResponse.body) {
          try {
            await upstreamResponse.body.cancel();
          } catch {
            // Ignore cancellation error
          }
        }
        return buildStaleResponse(
          cachedResponse,
          effectiveTtl,
          cachedAgeSeconds,
          upstreamResponse.status
        );
      }

      const errorHeaders = buildClientHeaders(upstreamResponse.headers, {
        "Cache-Control": "no-store",
        "X-Data-Status": "ERROR",
        "X-Cache-Status": "MISS",
        "X-Upstream-Status": String(upstreamResponse.status),
      });

      return new Response(upstreamResponse.body, {
        status: upstreamResponse.status,
        statusText: upstreamResponse.statusText,
        headers: errorHeaders,
      });
    }

    // 4. Cache successful 2xx responses in caches.default (with extended stale retention)
    const isCacheable = upstreamResponse.status >= 200 && upstreamResponse.status < 300;

    if (isCacheable) {
      const nowMs = Date.now();
      const staleRetention = computeStaleRetentionSeconds(effectiveTtl);
      const responseForCache = upstreamResponse.clone();

      const cacheHeaders = buildClientHeaders(responseForCache.headers, {
        "Cache-Control": `public, max-age=${staleRetention}`,
        "X-Proxy-Internal-Cached-At": String(nowMs),
        "X-Proxy-Internal-TTL": String(effectiveTtl),
      });

      const entryToStore = new Response(responseForCache.body, {
        status: responseForCache.status,
        statusText: responseForCache.statusText,
        headers: cacheHeaders,
      });

      ctx.waitUntil(cache.put(cacheKey, entryToStore));

      const clientHeaders = buildClientHeaders(upstreamResponse.headers, {
        "Cache-Control": `public, max-age=${effectiveTtl}`,
        "Age": "0",
        "X-Data-Status": "FRESH",
        "X-Cache-Status": cachedResponse ? "REVALIDATED" : "MISS",
        "X-Cache-TTL": String(effectiveTtl),
      });

      return new Response(upstreamResponse.body, {
        status: upstreamResponse.status,
        statusText: upstreamResponse.statusText,
        headers: clientHeaders,
      });
    }

    // 5. Pass through non-2xx, non-stale-fallback responses without caching
    const passthroughHeaders = buildClientHeaders(upstreamResponse.headers, {
      "Cache-Control": "no-store",
      "X-Data-Status": "ERROR",
      "X-Cache-Status": "BYPASS",
      "X-Upstream-Status": String(upstreamResponse.status),
    });

    return new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers: passthroughHeaders,
    });
  },
};