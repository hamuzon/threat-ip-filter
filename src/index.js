const IP_LIST_URL =
  "https://raw.githubusercontent.com/sykt-org/threat-ip-list/main/list/ips.txt";

const CACHE_KEY =
  "https://threat-ip-filter.internal/ip-list";

const CACHE_TTL = 300;

async function getBlockedIPs() {
  const cache = caches.default;
  const cached = await cache.match(CACHE_KEY);

  if (cached) {
    return new Set(
      (await cached.text())
        .split(/\r?\n/)
        .map(ip => ip.trim())
        .filter(ip => ip && !ip.startsWith("#"))
    );
  }

  const response = await fetch(IP_LIST_URL);

  if (!response.ok) {
    throw new Error(`IP list fetch failed: ${response.status}`);
  }

  const ips = (await response.text())
    .split(/\r?\n/)
    .map(ip => ip.trim())
    .filter(ip => ip && !ip.startsWith("#"));

  if (!ips.length) {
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
  async fetch(request) {
    const ip = request.headers.get("CF-Connecting-IP");

    try {
      const blockedIPs = await getBlockedIPs();

      if (ip && blockedIPs.has(ip.trim())) {
        return new Response("Forbidden", {
          status: 403,
          headers: {
            "Content-Type": "text/plain; charset=UTF-8",
            "Cache-Control": "no-store"
          }
        });
      }

      return await fetch(request);
    } catch (error) {
      console.error("Threat IP Filter Error:", error);

      return new Response("Service Unavailable", {
        status: 503,
        headers: {
          "Cache-Control": "no-store"
        }
      });
    }
  }
};
