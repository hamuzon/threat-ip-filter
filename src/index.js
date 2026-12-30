const IP_LIST_URL =
  "https://raw.githubusercontent.com/sykt-org/threat-ip-list/main/list/ips.txt";

const CACHE_KEY =
  "https://threat-ip-filter.internal/ips.txt";

const CACHE_TTL = 300;

async function getBlockedIPs() {
  const cache = caches.default;
  const cached = await cache.match(CACHE_KEY);

  if (cached) {
    const ips = (await cached.text())
      .split(/\r?\n/)
      .map(ip => ip.trim())
      .filter(ip => ip && !ip.startsWith("#"));

    if (ips.length > 0) {
      return new Set(ips);
    }
  }

  const response = await fetch(IP_LIST_URL);

  if (!response.ok) {
    throw new Error(`IP list HTTP ${response.status}`);
  }

  const text = await response.text();

  if (!text || text.trim().startsWith("<")) {
    throw new Error("Invalid IP list");
  }

  const ips = [...new Set(
    text.split(/\r?\n/)
      .map(ip => ip.trim())
      .filter(ip => ip && !ip.startsWith("#"))
  )];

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

function getClientIP(request) {
  const ip = request.headers.get("CF-Connecting-IP");
  return ip?.trim() || null;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    // 状態確認ページ
    const isStatusPage =
      ["hamusata.f5.si", "hamuzon-jp.f5.si"].includes(url.hostname) &&
      ["/threat-ip-filter", "/threat-ip-filter/"].includes(url.pathname);

    // Worker直接アクセス
    const isWorkerHome =
      url.hostname === "threat-ip-filter.hamusata.workers.dev" &&
      url.pathname === "/";

    if (isStatusPage || isWorkerHome) {
      try {
        const ips = await getBlockedIPs();

        return Response.json({
          status: "ok",
          service: "Threat IP Filter",
          host: url.hostname,
          protection: "active",
          ipList: {
            source: IP_LIST_URL,
            entries: ips.size,
            cacheSeconds: CACHE_TTL
          },
          checkedAt: new Date().toISOString()
        }, {
          headers: {
            "Cache-Control": "no-store"
          }
        });

      } catch (error) {
        console.error("Status Error:", error);

        return Response.json({
          status: "error",
          service: "Threat IP Filter",
          host: url.hostname,
          protection: "unavailable",
          error: error.message,
          checkedAt: new Date().toISOString()
        }, {
          status: 503,
          headers: {
            "Cache-Control": "no-store"
          }
        });
      }
    }

    // IPチェック
    const ip = getClientIP(request);

    if (ip) {
      try {
        const blockedIPs = await getBlockedIPs();

        if (blockedIPs.has(ip)) {
          return new Response("Forbidden", {
            status: 403,
            headers: {
              "Content-Type": "text/plain; charset=UTF-8",
              "Cache-Control": "no-store"
            }
          });
        }

      } catch (error) {
        console.error("IP Filter Error:", error);
      }

    } else {
      console.error(
        "Client IP unavailable. IP filtering skipped."
      );
    }

    // IP未取得・リスト取得失敗でも元サイトを表示
    return fetch(request);
  }
};
