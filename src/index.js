
const IP_LIST_URL =
  "https://raw.githubusercontent.com/sykt-org/threat-ip-list/main/list/ips.txt";

const CACHE_KEY =
  "https://threat-ip-filter.internal/ip-list";

const CACHE_TTL = 300;

async function getBlockedIPs(cache) {
  const cached = await cache.match(CACHE_KEY);

  if (cached) {
    const text = await cached.text();

    return new Set(
      text.split(/\r?\n/).filter(Boolean)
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
  async fetch(request, env, ctx) {
    const ip = request.headers.get("CF-Connecting-IP");

    if (!ip) {
      return Response.json(
        { error: "IP address unavailable" },
        { status: 400 }
      );
    }

    try {
      const blockedIPs = await getBlockedIPs(caches.default);
      const blocked = blockedIPs.has(ip.trim());

      return Response.json(
        {
          blocked,
          ip: ip.trim()
        },
        {
          status: blocked ? 403 : 200,
          headers: {
            "Cache-Control": "no-store"
          }
        }
      );
    } catch (error) {
      console.error("Threat IP filter error:", error);

      return Response.json(
        {
          error: "IP filter unavailable"
        },
        {
          status: 503,
          headers: {
            "Cache-Control": "no-store"
          }
        }
      );
    }
  }
};
