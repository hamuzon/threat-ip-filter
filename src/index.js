const IP_LIST_URL =
  "https://raw.githubusercontent.com/sykt-org/threat-ip-list/main/list/ips.txt";

const CACHE_KEY =
  "https://threat-ip-filter.internal/ips.txt";

const CACHE_TTL = 300;

async function getBlockedIPs() {
  const cache = caches.default;
  const cached = await cache.match(CACHE_KEY);

  if (cached) {
    const ips = (await cached.text()).split("\n").filter(Boolean);
    return new Set(ips);
  }

  const response = await fetch(IP_LIST_URL);

  if (!response.ok) {
    throw new Error(`IP list fetch failed: ${response.status}`);
  }

  const text = await response.text();

  if (!text || text.trim().startsWith("<")) {
    throw new Error("Invalid IP list");
  }

  const ips = text
    .split(/\r?\n/)
    .map(ip => ip.trim())
    .filter(ip => ip && !ip.startsWith("#"));

  if (ips.length === 0) {
    throw new Error("IP list is empty");
  }

  const uniqueIPs = [...new Set(ips)];

  await cache.put(
    CACHE_KEY,
    new Response(uniqueIPs.join("\n"), {
      headers: {
        "Cache-Control": `public, max-age=${CACHE_TTL}`
      }
    })
  );

  return new Set(uniqueIPs);
}

function statusResponse(host, ipCount) {
  return Response.json({
    status: "ok",
    service: "Threat IP Filter",
    host,
    protection: "active",
    ipList: {
      source: IP_LIST_URL,
      entries: ipCount,
      cacheSeconds: CACHE_TTL
    },
    message: "脅威IPフィルターは正常に動作しています。",
    checkedAt: new Date().toISOString()
  }, {
    headers: {
      "Cache-Control": "no-store"
    }
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const ip = request.headers.get("CF-Connecting-IP");

    try {
      const blockedIPs = await getBlockedIPs();

      // 動作確認用ページ
      if (
        url.pathname === "/threat-ip-filter" ||
        url.pathname === "/threat-ip-filter/"
      ) {
        return statusResponse(url.hostname, blockedIPs.size);
      }

      // 接続元IPをチェック
      if (!ip) {
        throw new Error("Client IP is unavailable");
      }

      if (blockedIPs.has(ip.trim())) {
        return new Response("Forbidden", {
          status: 403,
          headers: {
            "Content-Type": "text/plain; charset=UTF-8",
            "Cache-Control": "no-store"
          }
        });
      }

      // 問題なければ元のサイトへ
      return fetch(request);

    } catch (error) {
      console.error("Threat IP Filter Error:", error);

      return new Response("Service Unavailable", {
        status: 503,
        headers: {
          "Content-Type": "text/plain; charset=UTF-8",
          "Cache-Control": "no-store"
        }
      });
    }
  }
};
