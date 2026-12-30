
const IP_LIST_URL =
  "https://raw.githubusercontent.com/sykt-org/threat-ip-list/main/list/ips.txt";

const CACHE_KEY = "https://threat-ip-filter.internal/ip-list";

const CACHE_TTL = 300;

async function getBlockedIPs(cache) {
  const cached = await cache.match(CACHE_KEY);

  if (cached) {
    return new Set(await cached.text());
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

  await cache.put(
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
  async fetch(request, env, ctx) {
    const ip = request.headers.get("CF-Connecting-IP");

    if (!ip) {
      return new Response("Forbidden", { status: 403 });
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

      return Response.json({
        blocked: false,
        ip
      });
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
