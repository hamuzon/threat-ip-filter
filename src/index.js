const IP_LIST_URL =
  "https://raw.githubusercontent.com/sykt-org/threat-ip-list/main/list/ips.txt";

const CACHE_KEY =
  "https://threat-ip-filter.internal/ip-list";

const CACHE_TTL = 300;
const DOMAIN = "hamusata.f5.si";

async function getBlockedIPs() {
  const cache = caches.default;
  const cached = await cache.match(CACHE_KEY);

  if (cached) {
    return new Set(
      (await cached.text()).split(/\r?\n/).filter(Boolean)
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
    const url = new URL(request.url);
    const ip = request.headers.get("CF-Connecting-IP");

    if (!ip) {
      return new Response("Forbidden", {
        status: 403,
        headers: { "Cache-Control": "no-store" }
      });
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

      // workers.dev からの動作確認
      if (url.hostname.endsWith(".workers.dev")) {
        return Response.json({
          status: "ok",
          message: "Threat IP Filter is running",
          blocked: false,
          ip
        });
      }

      // 対象ドメイン以外は拒否
      if (
        url.hostname !== DOMAIN &&
        !url.hostname.endsWith(`.${DOMAIN}`)
      ) {
        return new Response("Unknown host", { status: 404 });
      }

      // 元の接続先へそのまま転送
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
