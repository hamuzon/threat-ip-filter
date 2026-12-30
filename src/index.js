const IP_LIST_URL =
  "https://raw.githubusercontent.com/sykt-org/threat-ip-list/main/list/ips.txt";

const CACHE_KEY =
  "https://threat-ip-filter.internal/ip-list";

const CACHE_TTL = 300;

const ORIGINS = {
  "hamusata.f5.si": "https://hamusata-f5-si.pages.dev",
  "mono.hamusata.f5.si": "https://mono.hamusata.f5.si"
};

async function getBlockedIPs() {
  const cached = await caches.default.match(CACHE_KEY);

  if (cached) {
    return new Set(
      (await cached.text()).split(/\r?\n/).filter(Boolean)
    );
  }

  const response = await fetch(IP_LIST_URL);

  if (!response.ok) {
    throw new Error(`IP list fetch failed: ${response.status}`);
  }

  const text = await response.text();

  const ips = text
    .split(/\r?\n/)
    .map(ip => ip.trim())
    .filter(ip => ip && !ip.startsWith("#"));

  if (!ips.length) {
    throw new Error("IP list is empty");
  }

  await caches.default.put(
    CACHE_KEY,
    new Response(ips.join("\n"), {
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
      return new Response("Forbidden", { status: 403 });
    }

    try {
      const blockedIPs = await getBlockedIPs();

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
      const origin = ORIGINS[incomingURL.hostname];

      if (!origin) {
        return new Response("Unknown host", { status: 404 });
      }

      const targetURL = new URL(origin);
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
