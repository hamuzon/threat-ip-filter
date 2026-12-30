
const IP_LIST_URL =
  "https://raw.githubusercontent.com/sykt-org/threat-ip-list/main/list/ips.txt";

const CACHE_KEY =
  "https://threat-ip-filter.internal/ips.txt";

const CACHE_TTL = 300;

const TEST_BLOCKED_IPS = new Set([
  "2400:4053:5123:2a00:45a7:7da9:8e8c:34e6"
]);

async function getBlockedIPs() {
  const cache = caches.default;
  const cached = await cache.match(CACHE_KEY);

  if (cached) {
    const ips = (await cached.text())
      .split(/\r?\n/)
      .filter(Boolean);

    if (ips.length > 0) return ips;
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

  return ips;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const ip = request.headers.get("CF-Connecting-IP")?.trim();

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

    const isBlockTest =
      url.hostname === "threat-ip-filter.hamusata.workers.dev" &&
      url.pathname === "/block-test";

    // テスト用ブロック
    if (isBlockTest) {
      if (TEST_BLOCKED_IPS.has(ip)) {
        return new Response("Forbidden - Test Block", {
          status: 403,
          headers: {
            "Cache-Control": "no-store"
          }
        });
      }

      return Response.json({
        status: "not-blocked",
        ip,
        message: "テスト対象IPと一致しません"
      });
    }

    // 状態確認ページ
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
            entries: ips.length,
            cacheSeconds: CACHE_TTL
          },
          test: {
            enabled: true,
            testIP: "2400:4053:5123:2a00:45a7:7da9:8e8c:34e6"
          },
          checkedAt: new Date().toISOString()
        }, {
          headers: {
            "Cache-Control": "no-store"
          }
        });

      } catch (error) {
        console.error(error);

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

    // 通常アクセスは元のサイトへ
    return fetch(request);
  }
};
