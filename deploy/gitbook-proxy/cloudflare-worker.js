/**
 * Cloudflare Worker: Serve MinerDNA GitBook Docs under /docs (Powered by GitBook)
 *
 * 1. Configure subdirectory `https://yourdomain.com/docs` in GitBook:
 *    https://app.gitbook.com/o/3a3oKTaxW3qGrkoV4ppP/sites/site_ENbDl
 * 2. Deploy this Worker and attach route: `yourdomain.com/docs*`
 */
const SUBDIRECTORY = "/docs";
const GITBOOK_PROXY_URL = "https://proxy.gitbook.site/sites/site_ENbDl";

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname !== SUBDIRECTORY && !url.pathname.startsWith(SUBDIRECTORY + "/")) {
      return fetch(request);
    }

    const strippedPath = url.pathname.slice(SUBDIRECTORY.length);
    const rawTarget = GITBOOK_PROXY_URL + strippedPath;
    const targetUrl = new URL(rawTarget.endsWith("/") ? rawTarget.slice(0, -1) : rawTarget);
    targetUrl.search = url.search;

    const headers = new Headers(request.headers);
    headers.set("Host", targetUrl.hostname);
    headers.set("X-Forwarded-Host", url.host);
    headers.set("X-Forwarded-Proto", url.protocol.replace(":", ""));

    return fetch(
      new Request(targetUrl.toString(), {
        method: request.method,
        headers,
        body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
        redirect: "manual",
      })
    );
  },
};
