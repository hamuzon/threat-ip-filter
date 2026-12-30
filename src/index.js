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
      .filter(Boolean);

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

export default {
  async fetch(request) {
    const url = new URL(request.url);

    const isStatusPage =
      (
        url.hostname === "hamusata.f5.si" ||
        url.hostname === "hamuzon-jp.f5.si"
      ) &&
      (
        url.pathname === "/threat-ip-filter" ||
        url.pathname === "/threat-ip-filter/"
      );

    const isWorkerHome =
      url.hostname === "threat-ip-filter.hamusata.workers.dev" &&
      url.pathname === "/";

    // 状態確認ページ
    if (isStatusPage || isWorkerHome) {
      try {
        const blockedIPs = await getBlockedIPs();

        return Response.json({
          status: "ok",
          service: "Threat IP Filter",
          host: url.hostname,
          protection: "active",
          ipList: {
            source: IP_LIST_URL,
            entries: blockedIPs.size,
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

    // 通常アクセスのIPチェック
    let blockedIPs;

    try {
      const ip = request.headers.get("CF-Connecting-IP");

      if (!ip) {
        throw new Error("Client IP unavailable");
      }

      blockedIPs = await getBlockedIPs();

      if (blockedIPs.has(ip.trim())) {
        return new Response("Forbidden", {
          status: 403,
          headers: {
            "Content-Type": "text/plain; charset=UTF-8",
            "Cache-Control": "no-store"
          }
        });
      }

    } catch (error) {
      console.error("Threat IP Check Error:", error);

      return new Response(
        `Threat IP Filter Error: ${error.message}`,
        {
          status: 503,
          headers: {
            "Content-Type": "text/plain; charset=UTF-8",
            "Cache-Control": "no-store"
          }
        }
      );
    }

    // 問題なければ元のサイトへ転送
    return fetch(request);
  }
};
