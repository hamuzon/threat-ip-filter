const IP_LIST_URL =
  "https://raw.githubusercontent.com/sykt-org/threat-ip-list/main/list/ips.txt";

const CACHE_KEY =
  "https://threat-ip-filter.internal/ip-list";

const CACHE_TTL = 300;

const PROTECTED_DOMAINS = [
  "hamusata.f5.si",
  "hamuzon-jp.f5.si"
];

function isProtectedHost(hostname) {
  return PROTECTED_DOMAINS.some(domain =>
    hostname === domain ||
    hostname.endsWith(`.${domain}`)
  );
}

async function getBlockedIPs() {
  const cache = caches.default;
  const cached = await cache.match(CACHE_KEY);

  if (cached) {
    return new Set(
      (await cached.text())
        .split(/\r?\n/)
        .map(ip => ip.trim())
        .filter(Boolean)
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
    const hostname = url.hostname.toLowerCase();
    const ip = request.headers.get("CF-Connecting-IP");

    if (!ip) {
      return new Response("Forbidden", {
        status: 403,
        headers: {
          "Cache-Control": "no-store"
        }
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

      // Worker動作確認
      if (hostname.endsWith(".workers.dev")) {
        return Response.json({
          status: "ok",
          blocked: false,
          ip,
          message: "Threat IP Filter is running"
        });
      }

      // 保護対象ドメイン
      if (isProtectedHost(hostname)) {
        return fetch(request);
      }

      // pages.dev の直接アクセス
      if (hostname.endsWith(".pages.dev")) {
        return fetch(request);
      }

      return new Response("Unknown host", {
        status: 404,
        headers: {
          "Cache-Control": "no-store"
        }
      });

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
