
const IP_LIST_URL =
  "https://raw.githubusercontent.com/sykt-org/threat-ip-list/main/list/ips.txt";

const CACHE_KEY =
  "https://threat-ip-filter.internal/ip-list";

const CACHE_TTL = 300;
const PAGES_ORIGIN = "https://hamusata-f5-si.pages.dev";

async function getBlockedIPs(cache) {
  const cached = await cache.match(CACHE_KEY);

  if (cached) {
    const text = await cached.text();

    return new Set(
      text.split(/\r?\n/).map(ip => ip.trim()).filter(Boolean)
    );
  }

  const response = await fetch(IP_LIST_URL, {
    headers: {
      "User-Agent": "Cloudflare-Workers-threat-ip-filter"
    }
  });

  if (!response.ok) {
    throw new Error(`IP list fetch failed: ${response.status}`);
  }

  const text = await response.text();

  const ips = text
    .split(/\r?\n/)
    .map(ip => ip.trim())
    .filter(ip => ip && !ip.startsWith("#"));

  if (ips.length === 0) {
    throw new Error("IP list is empty");
  }

  const list = ips.join("\n");

  await cache.put(
    CACHE_KEY,
    new Response(list, {
      headers: {
        "Cache-Control": `max-age=${CACHE_TTL}`
      }
    })
  );

  return new Set(ips);
}

export default {
  async fetch(request) {
    const ip = request.headers.get("CF-Connecting-IP");

    if (!ip) {
      return new Response("Forbidden", {
        status: 403,
        headers: { "Cache-Control": "no-store" }
      });
    }

    try {
      const blockedIPs = await getBlockedIPs(caches.default);

      if (blockedIPs.has(ip.trim())) {
        return new Response("Forbidden", {
          status: 403,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store"
          }
        });
      }

      const incomingURL = new URL(request.url);
      const targetURL = new URL(PAGES_ORIGIN);

      targetURL.pathname = incomingURL.pathname;
      targetURL.search = incomingURL.search;

      const headers = new Headers(request.headers);
      headers.delete("host");

      const upstreamRequest = new Request(targetURL, {
        method: request.method,
        headers,
        body: ["GET", "HEAD"].includes(request.method)
          ? undefined
          : request.body,
        redirect: "manual"
      });

      return await fetch(upstreamRequest);

    } catch (error) {
      console.error("Threat IP filter error:", error);

      return new Response("Service Unavailable", {
        status: 503,
        headers: {
          "Cache-Control": "no-store"
        }
      });
    }
  }
};
