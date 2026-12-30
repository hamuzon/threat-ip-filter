function getClientIP(request) {
  const ip = request.headers.get("CF-Connecting-IP");
  return ip?.trim() || null;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    const isStatusPage =
      ["hamusata.f5.si", "hamuzon-jp.f5.si"].includes(url.hostname) &&
      ["/threat-ip-filter", "/threat-ip-filter/"].includes(url.pathname);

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
          headers: { "Cache-Control": "no-store" }
        });
      } catch (error) {
        console.error("Status Error:", error);

        return Response.json({
          status: "error",
          protection: "unavailable",
          error: error.message
        }, { status: 503 });
      }
    }

    // IP取得に失敗してもサイト表示は継続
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
      console.error("Client IP unavailable; filtering skipped.");
    }

    return fetch(request);
  }
};
