"""GitBook live reverse-proxy and GitBook-synced fallback renderer for /docs."""

from __future__ import annotations

import html as html_lib
import os
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

GITBOOK_ORG_ID = "3a3oKTaxW3qGrkoV4ppP"
GITBOOK_SITE_ID = "site_ENbDl"
GITBOOK_PUBLISHED_URL = "https://minerdna.gitbook.io/minerdna-docs"
GITBOOK_PROXY_ORIGIN = f"https://proxy.gitbook.site/sites/{GITBOOK_SITE_ID}"
GITBOOK_APP_URL = f"https://app.gitbook.com/o/{GITBOOK_ORG_ID}/sites/{GITBOOK_SITE_ID}"
GITBOOK_PREVIEW_URL = f"https://sites.gitbook.com/preview/{GITBOOK_SITE_ID}/"
GITBOOK_REPO_URL = "https://github.com/AhmedFouad15/MinerDNA"

DOCS_MOUNT_PREFIX = "/docs"
DEFAULT_DOCS_DIR = Path(__file__).resolve().parent.parent / "documentation"

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-encoding",
        "content-length",
        "x-frame-options",
    }
)

_STATIC_ASSET_EXTS = frozenset(
    {
        ".js",
        ".mjs",
        ".css",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".json",
        ".xml",
        ".txt",
        ".pdf",
    }
)


@dataclass(frozen=True)
class ProxyResponse:
    status: int
    body: bytes
    content_type: str
    headers: dict[str, str]
    source: str  # "gitbook_proxy" or "local_fallback"


@dataclass(frozen=True)
class NavItem:
    title: str
    rel_file: str  # e.g. "README.md" or "services/investigate-mode.md"
    slug: str  # e.g. "" or "services/investigate-mode"
    group: str
    depth: int


def resolve_gitbook_upstream(explicit_url: str | None = None) -> str | None:
    """Resolve the upstream GitBook URL from explicit arg or MINERDNA_GITBOOK_URL env var.

    Returns None when explicitly disabled (e.g. ``MINERDNA_GITBOOK_OFFLINE=1`` or empty explicit arg).
    """
    if explicit_url is not None:
        cleaned = explicit_url.strip().rstrip("/")
        if not cleaned or cleaned.lower() in ("off", "none", "local", "offline"):
            return None
        if cleaned.startswith(("http://", "https://")):
            return cleaned
        return None

    if os.environ.get("MINERDNA_GITBOOK_OFFLINE", "").strip().lower() in ("1", "true", "yes"):
        return None

    env_url = os.environ.get("MINERDNA_GITBOOK_URL", "").strip().rstrip("/")
    if env_url:
        if env_url.lower() in ("off", "none", "local", "offline"):
            return None
        if env_url.startswith(("http://", "https://")):
            return env_url

    return GITBOOK_PUBLISHED_URL


def _is_asset_path(path: str) -> bool:
    low = path.lower()
    if low.startswith(("/~gitbook/", "/_next/", "/docs/~gitbook/", "/docs/_next/")):
        return True
    suffix = Path(low).suffix
    return suffix in _STATIC_ASSET_EXTS


_GITBOOK_BRIDGE_SNIPPET = """<style id="minerdna-docs-bridge-css">
[data-gb-header-content="true"] > div:first-child{flex-basis:auto!important;max-width:none!important;gap:12px!important}
#minerdna-docs-back-btn{display:inline-flex!important;align-items:center;gap:6px;height:32px;padding:0 12px;border-radius:999px;border:1px solid rgba(24,24,27,0.18);background:rgba(255,255,255,0.95);color:#18181b;font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:12.5px;font-weight:600;line-height:1;letter-spacing:-0.01em;text-decoration:none;white-space:nowrap;flex-shrink:0;cursor:pointer;transition:background .15s ease,border-color .15s ease,transform .15s ease;box-shadow:0 1px 2px rgba(0,0,0,0.05)}
#minerdna-docs-back-btn:hover{background:#f4f4f5;border-color:rgba(24,24,27,0.42)}
html.dark #minerdna-docs-back-btn{border-color:rgba(244,244,245,0.22);background:rgba(24,24,28,0.95);color:#f4f4f5}
html.dark #minerdna-docs-back-btn:hover{background:#27272c;border-color:rgba(244,244,245,0.45)}
#minerdna-docs-back-btn .md-back-arrow{display:inline-block;transition:transform .16s ease}
#minerdna-docs-back-btn:hover .md-back-arrow{transform:translateX(-2px)}
#minerdna-docs-back-float{position:fixed;left:16px;bottom:16px;z-index:60}
@media (max-width:767px){
  [data-gb-header-content="true"]{gap:8px!important;padding-left:12px!important;padding-right:12px!important}
  [data-gb-header-content="true"] > div:first-child{gap:8px!important;min-width:0!important}
  [data-gb-header-content="true"] a[class*="headerlogo"]{flex-shrink:0!important}
  [data-gb-header-content="true"] a[class*="headerlogo"] img{height:24px!important;width:auto!important;max-width:132px!important}
  #minerdna-docs-back-btn{position:fixed!important;left:14px;bottom:calc(16px + env(safe-area-inset-bottom,0px));z-index:60;height:36px;padding:0 14px;font-size:12.5px;max-width:calc(100vw - 28px);box-shadow:0 8px 24px rgba(0,0,0,0.18);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px)}
  #minerdna-docs-back-btn span:last-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
}
@media (min-width:1024px){
  aside[data-gb-table-of-contents="true"]{position:sticky!important;top:4rem!important;height:calc(100dvh - 4rem)!important;max-height:calc(100dvh - 4rem)!important;contain:layout style}
  aside.group\\/aside{position:sticky!important;top:4rem!important;max-height:calc(100dvh - 4rem)!important;contain:layout style}
}
footer[data-gb-site-footer="true"]{position:relative;z-index:20;contain:layout style paint}
</style>
<script id="minerdna-docs-bridge-js">
(function(){
  var RETURN_KEY="minerdna-docs-return";
  var LABELS={"/":"Home","/services":"Services","/investigate":"Investigate","/inspect":"Inspect","/era-index":"Era Index","/guide/investigate":"Investigate Guide","/guide/inspect":"Inspect Guide","/guide/era-index":"Era Index Guide"};
  var BLOCKED_ROOT_VARS={"--toc-height":1,"--toc-top-offset":1,"--outline-height":1,"--outline-top-offset":1};
  /* Prevent GitBook scroll-frame --toc-height root-style thrashing against the footer; native CSS sticky handles it at 60/120fps */
  try{
    var rootStyle=document.documentElement&&document.documentElement.style;
    if(rootStyle&&typeof rootStyle.setProperty==="function"){
      var origSetProp=rootStyle.setProperty.bind(rootStyle);
      rootStyle.setProperty=function(prop,val,prio){
        if(BLOCKED_ROOT_VARS[prop])return;
        return origSetProp(prop,val,prio);
      };
    }
  }catch(_e){}

  function parseOriginRef(){
    try{
      if(!document.referrer)return null;
      var u=new URL(document.referrer);
      if(u.origin!==window.location.origin)return null;
      var p=(u.pathname||"/").replace(/\\/+$/,"")||"/";
      if(p==="/docs"||p.indexOf("/docs/")===0)return null;
      return{path:p+(u.search||""),label:LABELS[p]||"MinerDNA"};
    }catch(_e){return null;}
  }
  function resolveReturnInfo(){
    var fromRef=parseOriginRef();
    if(fromRef){
      try{sessionStorage.setItem(RETURN_KEY,JSON.stringify(fromRef));}catch(_e){}
      return fromRef;
    }
    try{
      var raw=sessionStorage.getItem(RETURN_KEY);
      if(raw){
        var obj=JSON.parse(raw);
        if(obj&&typeof obj.path==="string"&&obj.path.charAt(0)==="/"&&obj.path.indexOf("//")!==0&&obj.path.indexOf("/docs")!==0){
          return{path:obj.path,label:String(obj.label||"MinerDNA")};
        }
      }
    }catch(_e){}
    return{path:"/",label:"Home"};
  }
  function syncThemeBeforeLeave(){
    try{
      var isDarkNow=document.documentElement.classList.contains("dark");
      localStorage.setItem("minerdna-theme",isDarkNow?"dark":"light");
    }catch(_e){}
  }

  /* Pre-paint theme sync BEFORE GitBook next-themes initializes */
  var fromApp=parseOriginRef();
  try{
    var siteTheme=localStorage.getItem("minerdna-theme")==="dark"?"dark":"light";
    var curGb=localStorage.getItem("theme");
    if(fromApp||!curGb||curGb==="system"){
      localStorage.setItem("theme",siteTheme);
    }
    var activeTheme=localStorage.getItem("theme")==="dark"?"dark":"light";
    var rootEl=document.documentElement;
    rootEl.classList.remove("light","dark");
    rootEl.classList.add(activeTheme);
    rootEl.style.colorScheme=activeTheme;
  }catch(_e){}

  function wireLogoToLanding(){
    var headerContent=document.querySelector('[data-gb-header-content="true"]');
    if(!headerContent)return;
    var logoLink=headerContent.querySelector('a[class*="headerlogo"]')||headerContent.querySelector('a[href="/docs"]');
    if(logoLink&&logoLink.id!=="minerdna-docs-back-btn"){
      logoLink.setAttribute("data-minerdna-home-logo","true");
      logoLink.setAttribute("href","/");
      logoLink.setAttribute("title","Back to MinerDNA Landing Page");
    }
  }

  /* Capture-phase click handler for both the MinerDNA logo (-> /) and Back button (-> previous page) */
  document.addEventListener("click",function(ev){
    var t=ev.target;
    if(!t||typeof t.closest!=="function")return;
    var backEl=t.closest("#minerdna-docs-back-btn");
    if(backEl){
      ev.preventDefault();
      if(typeof ev.stopImmediatePropagation==="function")ev.stopImmediatePropagation();
      syncThemeBeforeLeave();
      var dest=resolveReturnInfo().path||"/";
      window.location.assign(dest);
      return;
    }
    var logoLink=t.closest('[data-gb-header-content="true"] a[data-minerdna-home-logo="true"], [data-gb-header-content="true"] a[class*="headerlogo"]');
    if(!logoLink)return;
    ev.preventDefault();
    if(typeof ev.stopImmediatePropagation==="function")ev.stopImmediatePropagation();
    syncThemeBeforeLeave();
    window.location.assign("/");
  },true);

  function mountBackButton(){
    wireLogoToLanding();
    var info=resolveReturnInfo();
    var isMobile=window.innerWidth<768;
    var btn=document.getElementById("minerdna-docs-back-btn");
    if(!btn){
      btn=document.createElement("a");
      btn.id="minerdna-docs-back-btn";
      var arrow=document.createElement("span");
      arrow.className="md-back-arrow";
      arrow.setAttribute("aria-hidden","true");
      arrow.textContent="\\u2190";
      var txt=document.createElement("span");
      btn.appendChild(arrow);
      btn.appendChild(txt);
    }
    btn.setAttribute("href",info.path);
    btn.setAttribute("aria-label","Back to "+info.label);
    if(btn.lastElementChild)btn.lastElementChild.textContent="Back to "+info.label;
    var headerContent=document.querySelector('[data-gb-header-content="true"]');
    var leftSlot=headerContent&&headerContent.firstElementChild;
    var targetParent=(!isMobile&&leftSlot)?leftSlot:document.body;
    if(targetParent&&btn.parentElement!==targetParent){
      targetParent.appendChild(btn);
    }
  }

  function ensureMountedAfterHydration(){
    var rootEl=document.documentElement;
    if(rootEl&&rootEl.classList&&rootEl.classList.contains("hydrated")){
      mountBackButton();
    }
  }

  function startPostHydrationHooks(){
    /* Mount immediately if already hydrated, otherwise wait for html.hydrated (zero React hydration mismatch) */
    ensureMountedAfterHydration();
    if(typeof MutationObserver==="function"){
      var rootObs=new MutationObserver(function(){
        syncThemeBeforeLeave();
        if(document.documentElement.classList.contains("hydrated")){
          setTimeout(mountBackButton,0);
        }
      });
      rootObs.observe(document.documentElement,{attributes:true,attributeFilter:["class"]});
    }
    /* Fallback mount if hydrated class was delayed or not used */
    setTimeout(mountBackButton,900);
    setTimeout(mountBackButton,2000);
    window.addEventListener("popstate",function(){setTimeout(mountBackButton,50);});
    window.addEventListener("resize",function(){mountBackButton();});
  }

  if(document.readyState==="loading"){
    document.addEventListener("DOMContentLoaded",startPostHydrationHooks,{once:true});
  }else{
    startPostHydrationHooks();
  }
})();
</script>"""


def _inject_gitbook_bridge(raw_html: str) -> str:
    """Inject pre-paint theme sync and dynamic 'Back to <page>' bridge into proxied GitBook HTML."""
    if 'id="minerdna-docs-bridge-js"' in raw_html:
        return raw_html
    m = re.search(r"<head(?:\s[^>]*)?>", raw_html, flags=re.IGNORECASE)
    if m:
        pos = m.end()
        return raw_html[:pos] + _GITBOOK_BRIDGE_SNIPPET + raw_html[pos:]
    return _GITBOOK_BRIDGE_SNIPPET + raw_html


def _rewrite_gitbook_text(
    raw_text: str,
    upstream_base: str,
    content_type: str = "text/html",
    mount_prefix: str = DOCS_MOUNT_PREFIX,
) -> str:
    """Rewrite path-relative GitBook URLs in HTML, Next.js RSC streams, and JSON so /docs works seamlessly.

    Preserves absolute ``https://<upstream_host>/<upstream_path>/~gitbook/image?...`` URLs so Next.js
    length-prefixed Flight ``T<hex>,`` chunks retain exact byte lengths and CDN images load directly.
    """
    parsed = urllib.parse.urlparse(upstream_base)
    upstream_origin = f"{parsed.scheme}://{parsed.netloc}"
    upstream_path = parsed.path.rstrip("/")
    prefix = mount_prefix.rstrip("/")
    ct_low = content_type.lower()

    out = raw_text

    # 1. Rewrite path-relative occurrences of upstream_path (e.g. "/minerdna-docs" -> "/docs")
    #    in HTML attributes, Next.js __next_f flight payloads, text/x-component, and site-index JSON.
    #    Negative lookbehind on hostname ensures https://minerdna.gitbook.io/minerdna-docs/~gitbook/image
    #    stays untouched (preserving Flight T<hex>, chunk byte lengths).
    if upstream_path and upstream_path != prefix:
        out = re.sub(
            r'(?<=["\'=:\\\s])' + re.escape(upstream_path) + r'(?=[/"\'\\?&#<,\s\]}]|$)',
            prefix,
            out,
        )

    if "text/html" not in ct_low:
        return out

    # 2. For HTML attributes, also catch root-relative links on root-mounted custom GitBook domains
    #    (where upstream_path is empty or /sites/site_xxx).
    def _rewrite_attr(match: re.Match[str]) -> str:
        attr = match.group(1)
        quote = match.group(2)
        target = match.group(3)
        if (
            target.startswith("//")
            or target == prefix
            or target.startswith(prefix + "/")
            or target.startswith("/static/")
            or target.startswith("/api/")
            or target in ("/", "/services", "/investigate", "/inspect", "/era-index")
        ):
            return match.group(0)
        if upstream_path and (target == upstream_path or target.startswith(upstream_path + "/")):
            remainder = target[len(upstream_path) :]
            new_target = prefix + (remainder if remainder.startswith("/") else ("/" + remainder if remainder else ""))
        else:
            new_target = prefix + target
        return f"{attr}={quote}{new_target}{quote}"

    out = re.sub(
        r'\b(href|src|action)=(["\'])(/[^"\']*)\2',
        _rewrite_attr,
        out,
    )

    # Rewrite non-image absolute navigation hrefs pointing at upstream_origin
    def _rewrite_abs_href(match: re.Match[str]) -> str:
        quote = match.group(1)
        target = match.group(2)
        if "/~gitbook/image" in target:
            return match.group(0)
        rem = target[len(upstream_origin) :]
        if upstream_path and (rem == upstream_path or rem.startswith(upstream_path + "/")):
            rem = rem[len(upstream_path) :]
        new_target = prefix + (rem if rem.startswith("/") else ("/" + rem if rem else ""))
        return f"href={quote}{new_target}{quote}"

    out = re.sub(
        r'\bhref=(["\'])(' + re.escape(upstream_origin) + r'(?:/[^"\']*)?)\1',
        _rewrite_abs_href,
        out,
    )
    return _inject_gitbook_bridge(out)


# Backward-compatible alias
def _rewrite_gitbook_html(raw_html: str, upstream_base: str, mount_prefix: str = DOCS_MOUNT_PREFIX) -> str:
    return _rewrite_gitbook_text(raw_html, upstream_base, "text/html", mount_prefix)


def _rewrite_location_header(location: str, upstream_base: str, mount_prefix: str = DOCS_MOUNT_PREFIX) -> str:
    prefix = mount_prefix.rstrip("/")
    parsed_up = urllib.parse.urlparse(upstream_base)
    upstream_origin = f"{parsed_up.scheme}://{parsed_up.netloc}"
    upstream_path = parsed_up.path.rstrip("/")

    if location.startswith(upstream_base):
        rem = location[len(upstream_base) :]
        if not rem or rem == "/":
            return prefix
        return prefix + (rem if rem.startswith("/") else "/" + rem)
    if location.startswith(upstream_origin + "/"):
        rem = location[len(upstream_origin) :]
        if rem == prefix or rem.startswith(prefix + "/"):
            return rem
        return prefix + rem
    if location.startswith("/") and not location.startswith("//"):
        if location == prefix or location.startswith(prefix + "/"):
            return location
        if upstream_path and (location == upstream_path or location.startswith(upstream_path + "/")):
            rem = location[len(upstream_path) :]
            return prefix + (rem if rem.startswith("/") else ("/" + rem if rem else ""))
        return prefix + location
    return location


def proxy_gitbook_request(
    method: str,
    req_path: str,
    query: str,
    req_headers: dict[str, str],
    req_body: bytes | None,
    upstream_base: str,
    timeout: float = 6.0,
) -> tuple[ProxyResponse | None, str | None]:
    """Forward a /docs (or /~gitbook, /_next) request to the live GitBook origin.

    Returns ``(ProxyResponse, None)`` on a usable upstream response, or
    ``(None, reason_str)`` when a document request should fall back to local synced docs
    (for instance when the GitBook site is unpublished, auth-gated, or unreachable offline).
    """
    prefix = DOCS_MOUNT_PREFIX
    parsed_up = urllib.parse.urlparse(upstream_base)
    upstream_path = parsed_up.path.rstrip("/")

    if req_path == prefix or req_path == prefix + "/":
        subpath = ""
    elif req_path.startswith(prefix + "/"):
        subpath = req_path[len(prefix) :]
    elif upstream_path and (req_path == upstream_path or req_path.startswith(upstream_path + "/")):
        subpath = req_path[len(upstream_path) :]
    else:
        # Passthrough for root-mounted GitBook internal paths (/~gitbook/*, /_next/*)
        subpath = req_path

    # Avoid trailing-slash 308 hops on GitBook routes
    if subpath and subpath != "/" and subpath.endswith("/"):
        subpath = subpath.rstrip("/")
    target_url = upstream_base.rstrip("/") + ("" if subpath in ("", "/") else subpath)
    if query:
        target_url = f"{target_url}?{query}"

    forward_headers: dict[str, str] = {
        "Host": parsed_up.netloc,
        "Accept-Encoding": "identity",
        "User-Agent": req_headers.get("User-Agent", "MinerDNA-Docs-Proxy/1.0"),
    }
    for hdr in (
        "Accept",
        "Accept-Language",
        "Content-Type",
        "Cookie",
        "RSC",
        "Next-Router-Prefetch",
        "Next-Router-Segment-Prefetch",
        "X-Forwarded-For",
    ):
        val = req_headers.get(hdr)
        if val:
            forward_headers[hdr] = val

    # Map /docs back to upstream_path inside Next.js RSC router headers so client-side navigation works
    for rsc_hdr in ("Next-URL", "Next-Router-State-Tree"):
        val = req_headers.get(rsc_hdr)
        if val:
            if upstream_path and upstream_path != prefix:
                val = val.replace(prefix + "/", upstream_path + "/").replace(
                    urllib.parse.quote(prefix + "/", safe=""),
                    urllib.parse.quote(upstream_path + "/", safe=""),
                )
                if val == prefix:
                    val = upstream_path
            forward_headers[rsc_hdr] = val

    orig_host = req_headers.get("Host")
    if orig_host:
        forward_headers["X-Forwarded-Host"] = orig_host
    forward_headers["X-Forwarded-Proto"] = req_headers.get("X-Forwarded-Proto", "http")

    try:
        resp = requests.request(
            method=method.upper(),
            url=target_url,
            headers=forward_headers,
            data=req_body if req_body else None,
            allow_redirects=False,
            timeout=timeout,
        )
    except requests.RequestException as exc:
        return None, f"Upstream GitBook unreachable ({exc.__class__.__name__})"

    # Detect auth-wall redirects (e.g. unpublished preview URL redirecting to app.gitbook.com/auth)
    loc = resp.headers.get("Location", "")
    is_asset = _is_asset_path(req_path)
    if not is_asset:
        if resp.status_code in (301, 302, 303, 307, 308) and "app.gitbook.com" in loc and "/auth" in loc:
            return None, "GitBook site is not publicly published yet (preview requires authentication)"
        if resp.status_code in (401, 403, 404, 502, 503, 504):
            return None, f"Upstream GitBook returned HTTP {resp.status_code}"

    content_type = resp.headers.get("Content-Type", "application/octet-stream")
    body = resp.content
    extra_headers: dict[str, str] = {"X-MinerDNA-Docs-Source": "gitbook-live"}

    for k, v in resp.headers.items():
        kl = k.lower()
        if kl in _HOP_BY_HOP_HEADERS or kl in ("content-type", "content-security-policy", "content-security-policy-report-only"):
            continue
        if kl == "location":
            extra_headers["Location"] = _rewrite_location_header(v, upstream_base, DOCS_MOUNT_PREFIX)
        elif kl == "cache-control":
            extra_headers["Cache-Control"] = v
        elif kl in ("etag", "last-modified", "vary", "x-gitbook-route-type", "x-gitbook-route-site"):
            extra_headers[k] = v

    ct_low = content_type.lower()
    if body and any(tok in ct_low for tok in ("text/html", "text/x-component", "application/json")):
        try:
            decoded = body.decode("utf-8", errors="replace")
            rewritten = _rewrite_gitbook_text(decoded, upstream_base, content_type, DOCS_MOUNT_PREFIX)
            body = rewritten.encode("utf-8")
        except Exception:
            pass

    return (
        ProxyResponse(
            status=resp.status_code,
            body=body,
            content_type=content_type,
            headers=extra_headers,
            source="gitbook_proxy",
        ),
        None,
    )


# ---------------------------------------------------------------------------
# GitBook-Synced Local Fallback Renderer (documentation/SUMMARY.md + 23 pages)
# ---------------------------------------------------------------------------


def _file_to_slug(rel_file: str) -> str:
    norm = rel_file.replace("\\", "/").lstrip("./")
    if norm.lower() == "readme.md":
        return ""
    if norm.lower().endswith("/readme.md"):
        return norm[: -len("/readme.md")]
    if norm.lower().endswith(".md"):
        return norm[:-3]
    return norm


def parse_gitbook_summary(docs_dir: Path = DEFAULT_DOCS_DIR) -> list[NavItem]:
    """Parse GitBook SUMMARY.md into ordered navigation items with group headings and depths."""
    summary_path = docs_dir / "SUMMARY.md"
    if not summary_path.is_file():
        return []
    items: list[NavItem] = []
    current_group = "Overview"
    for raw_line in summary_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.rstrip()
        if line.startswith("## "):
            current_group = line[3:].strip()
            continue
        m = re.match(r"^(\s*)\*\s+\[([^\]]+)\]\(([^)]+)\)", line)
        if not m:
            continue
        indent = len(m.group(1))
        title = m.group(2).strip()
        rel_file = m.group(3).strip()
        depth = indent // 2
        items.append(
            NavItem(
                title=title,
                rel_file=rel_file,
                slug=_file_to_slug(rel_file),
                group=current_group,
                depth=depth,
            )
        )
    return items


_GITBOOK_SLUG_ALIASES: tuple[tuple[str, str], ...] = (
    ("welcome-to-minerdna", ""),
    ("services/services/", "services/"),
    ("services/services", "services"),
    ("forensic-approaches/approaches", "approaches"),
    ("forensic-approaches/layer-1-hardware-and-nonces/", "approaches/"),
    ("forensic-approaches/layer-4-onchain-and-cryptography/", "approaches/"),
    ("forensic-approaches/", "approaches/"),
    ("scoring-guardrails-and-validation/scoring-and-guardrails", "scoring-and-guardrails"),
    ("scoring-guardrails-and-validation/", "scoring-and-guardrails/"),
    ("research-and-citations/", "research/"),
    ("getting-started-and-usage/", "usage/"),
)


def _normalize_gitbook_subpath(subpath: str) -> str:
    clean = subpath.strip("/")
    for src, dst in _GITBOOK_SLUG_ALIASES:
        if src.endswith("/"):
            if clean.startswith(src):
                return (dst + clean[len(src) :]).strip("/")
        elif clean == src:
            return dst
    return clean


def _resolve_doc_file(subpath: str, docs_dir: Path) -> tuple[Path | None, str]:
    """Resolve a /docs/<subpath> request to a Markdown file inside docs_dir."""
    clean = _normalize_gitbook_subpath(subpath)
    root_resolved = docs_dir.resolve()
    candidates: list[str]
    if not clean:
        candidates = ["README.md"]
    else:
        candidates = [
            f"{clean}.md",
            f"{clean}/README.md",
            clean,
        ]
    for cand in candidates:
        p = (docs_dir / cand).resolve()
        try:
            p.relative_to(root_resolved)
        except ValueError:
            continue
        if p.is_file() and p.suffix.lower() == ".md":
            rel = p.relative_to(root_resolved).as_posix()
            return p, _file_to_slug(rel)
    return None, clean


def _strip_frontmatter(md_text: str) -> tuple[dict[str, str], str]:
    meta: dict[str, str] = {}
    if not md_text.startswith("---"):
        return meta, md_text
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n?", md_text, flags=re.DOTALL)
    if not m:
        return meta, md_text
    for line in m.group(1).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip().lower()] = v.strip().strip('"').strip("'")
    return meta, md_text[m.end() :]


def _expand_gitbook_includes(md_text: str, current_file: Path, docs_dir: Path) -> str:
    root_resolved = docs_dir.resolve()

    def _repl(match: re.Match[str]) -> str:
        rel_inc = match.group(1).strip()
        target = (current_file.parent / rel_inc).resolve()
        try:
            target.relative_to(root_resolved)
        except ValueError:
            return ""
        if target.is_file():
            return target.read_text(encoding="utf-8", errors="replace")
        return ""

    return re.sub(r'\{%\s*include\s+"([^"]+)"\s*%\}', _repl, md_text)


def _resolve_relative_doc_href(href: str, current_file: Path, docs_dir: Path) -> str:
    href = href.strip()
    if href.startswith(("http://", "https://", "mailto:", "#", "/")):
        return href
    path_part, _, frag = href.partition("#")
    if not path_part:
        return "#" + frag
    root_resolved = docs_dir.resolve()
    resolved = (current_file.parent / path_part).resolve()
    try:
        rel = resolved.relative_to(root_resolved).as_posix()
    except ValueError:
        return href
    if rel.startswith(".gitbook/assets/"):
        asset_name = rel[len(".gitbook/assets/") :]
        return f"{DOCS_MOUNT_PREFIX}/.gitbook/assets/{asset_name}"
    slug = _file_to_slug(rel)
    url = DOCS_MOUNT_PREFIX if not slug else f"{DOCS_MOUNT_PREFIX}/{slug}"
    if frag:
        url = f"{url}#{frag}"
    return url


def _slugify_heading(text: str) -> str:
    plain = re.sub(r"<[^>]+>", "", text)
    plain = re.sub(r"[`*_~]", "", plain).strip().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")
    return slug or "section"


def _render_inline(text: str, current_file: Path, docs_dir: Path) -> str:
    # Protect inline code spans first
    code_tokens: list[str] = []

    def _stash_code(m: re.Match[str]) -> str:
        idx = len(code_tokens)
        code_tokens.append(f"<code>{html_lib.escape(m.group(1))}</code>")
        return f"\x00CODE{idx}\x00"

    s = re.sub(r"`([^`]+)`", _stash_code, text)
    s = html_lib.escape(s)

    # Links [label](url)
    def _repl_link(m: re.Match[str]) -> str:
        label = m.group(1)
        raw_href = html_lib.unescape(m.group(2))
        resolved_href = _resolve_relative_doc_href(raw_href, current_file, docs_dir)
        ext = ' target="_blank" rel="noopener noreferrer"' if resolved_href.startswith(("http://", "https://")) else ""
        return f'<a href="{html_lib.escape(resolved_href, quote=True)}"{ext}>{label}</a>'

    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", _repl_link, s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", s)
    s = re.sub(r"(?<!\w)_([^_]+)_(?!\w)", r"<em>\1</em>", s)

    for idx, tok in enumerate(code_tokens):
        s = s.replace(f"\x00CODE{idx}\x00", tok)
    return s


def _render_card_table(raw_table_html: str, current_file: Path, docs_dir: Path) -> str:
    rows = re.findall(r"<tr>(.*?)</tr>", raw_table_html, flags=re.DOTALL)
    cards: list[str] = []
    for row in rows:
        cells = re.findall(r"<td>(.*?)</td>", row, flags=re.DOTALL)
        if len(cells) < 4:
            continue
        title_html = re.sub(r"</?strong>", "", cells[1]).strip()
        desc_html = cells[2].strip()
        href_m = re.search(r'href="([^"]+)"', cells[3])
        href = _resolve_relative_doc_href(href_m.group(1), current_file, docs_dir) if href_m else DOCS_MOUNT_PREFIX
        cards.append(
            f'<a class="gb-card" href="{html_lib.escape(href, quote=True)}">'
            f'<div class="gb-card-title">{title_html}</div>'
            f'<div class="gb-card-desc">{desc_html}</div>'
            f'<div class="gb-card-arrow">Explore &rarr;</div>'
            f"</a>"
        )
    if not cards:
        return ""
    return '<div class="gb-card-grid">' + "".join(cards) + "</div>"


def _render_gitbook_markdown(md_text: str, current_file: Path, docs_dir: Path) -> tuple[str, str, list[tuple[int, str, str]]]:
    """Convert GitBook-flavored Markdown to clean HTML + extract page title & TOC."""
    text = _expand_gitbook_includes(md_text, current_file, docs_dir)

    # 1. Stash <table data-view="cards"> blocks
    stashed_blocks: list[str] = []

    def _stash_html(html_snippet: str) -> str:
        idx = len(stashed_blocks)
        stashed_blocks.append(html_snippet)
        return f"\n\n@@BLOCK{idx}@@\n\n"

    text = re.sub(
        r'<table\s+data-view="cards"[^>]*>.*?</table>',
        lambda m: _stash_html(_render_card_table(m.group(0), current_file, docs_dir)),
        text,
        flags=re.DOTALL,
    )

    # 2. Stash fenced code & mermaid blocks
    def _stash_fence(m: re.Match[str]) -> str:
        lang = (m.group(1) or "").strip().lower()
        code = m.group(2)
        if lang == "mermaid":
            return _stash_html(f'<div class="mermaid">{html_lib.escape(code)}</div>')
        cls = f' class="language-{html_lib.escape(lang)}"' if lang else ""
        return _stash_html(f"<pre><code{cls}>{html_lib.escape(code)}</code></pre>")

    text = re.sub(r"```([a-zA-Z0-9_-]*)\r?\n(.*?)```", _stash_fence, text, flags=re.DOTALL)

    # 3. Convert GitBook {% hint style="..." %} ... {% endhint %}
    def _repl_hint(m: re.Match[str]) -> str:
        style = (m.group(1) or "info").strip().lower()
        inner = m.group(2).strip()
        inner_html, _, _ = _render_gitbook_markdown(inner, current_file, docs_dir)
        return _stash_html(f'<div class="gb-hint gb-hint-{html_lib.escape(style)}">{inner_html}</div>')

    text = re.sub(
        r'\{%\s*hint\s+style="([^"]+)"\s*%\}(.*?)\{%\s*endhint\s*%\}',
        _repl_hint,
        text,
        flags=re.DOTALL,
    )

    # 4. Convert GitBook {% tabs %} / {% tab title="..." %}
    def _repl_tabs(m: re.Match[str]) -> str:
        body = m.group(1)
        tab_matches = list(
            re.finditer(r'\{%\s*tab\s+title="([^"]+)"\s*%\}(.*?)\{%\s*endtab\s*%\}', body, flags=re.DOTALL)
        )
        if not tab_matches:
            return ""
        btns: list[str] = []
        panels: list[str] = []
        for idx, tm in enumerate(tab_matches):
            t_title = html_lib.escape(tm.group(1).strip())
            t_html, _, _ = _render_gitbook_markdown(tm.group(2).strip(), current_file, docs_dir)
            active = " active" if idx == 0 else ""
            btns.append(f'<button type="button" class="gb-tab-btn{active}" data-tab-idx="{idx}">{t_title}</button>')
            panels.append(f'<div class="gb-tab-panel{active}" data-tab-idx="{idx}">{t_html}</div>')
        return _stash_html(
            '<div class="gb-tabs"><div class="gb-tab-bar">'
            + "".join(btns)
            + '</div><div class="gb-tab-panels">'
            + "".join(panels)
            + "</div></div>"
        )

    text = re.sub(r"\{%\s*tabs\s*%\}(.*?)\{%\s*endtabs\s*%\}", _repl_tabs, text, flags=re.DOTALL)

    # 5. Convert GitBook {% stepper %} / {% step %}
    def _repl_stepper(m: re.Match[str]) -> str:
        body = m.group(1)
        steps = list(re.finditer(r"\{%\s*step\s*%\}(.*?)\{%\s*endstep\s*%\}", body, flags=re.DOTALL))
        if not steps:
            return ""
        parts: list[str] = []
        for idx, sm in enumerate(steps, start=1):
            s_html, _, _ = _render_gitbook_markdown(sm.group(1).strip(), current_file, docs_dir)
            parts.append(
                f'<div class="gb-step"><div class="gb-step-num">{idx}</div><div class="gb-step-body">{s_html}</div></div>'
            )
        return _stash_html('<div class="gb-stepper">' + "".join(parts) + "</div>")

    text = re.sub(r"\{%\s*stepper\s*%\}(.*?)\{%\s*endstepper\s*%\}", _repl_stepper, text, flags=re.DOTALL)

    # 6. Convert <details><summary>...</summary>...</details>
    def _repl_details(m: re.Match[str]) -> str:
        summary_txt = html_lib.escape(m.group(1).strip())
        inner_html, _, _ = _render_gitbook_markdown(m.group(2).strip(), current_file, docs_dir)
        return _stash_html(f"<details class=\"gb-details\"><summary>{summary_txt}</summary><div class=\"gb-details-body\">{inner_html}</div></details>")

    text = re.sub(
        r"<details>\s*<summary>(.*?)</summary>(.*?)</details>",
        _repl_details,
        text,
        flags=re.DOTALL,
    )

    # 7. Parse remaining line-by-line Markdown blocks (headings, tables, lists, paragraphs, rules)
    lines = text.splitlines()
    out: list[str] = []
    toc: list[tuple[int, str, str]] = []
    page_title = ""
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()

        if not stripped:
            i += 1
            continue

        # Stashed HTML block
        bm = re.fullmatch(r"@@BLOCK(\d+)@@", stripped)
        if bm:
            out.append(stashed_blocks[int(bm.group(1))])
            i += 1
            continue

        # Horizontal rule
        if stripped in ("---", "***", "___"):
            out.append("<hr />")
            i += 1
            continue

        # Heading
        hm = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if hm:
            lvl = len(hm.group(1))
            raw_heading = hm.group(2).strip()
            rendered_h = _render_inline(raw_heading, current_file, docs_dir)
            hid = _slugify_heading(raw_heading)
            if lvl == 1 and not page_title:
                page_title = re.sub(r"<[^>]+>", "", rendered_h)
            if lvl in (2, 3):
                toc.append((lvl, re.sub(r"<[^>]+>", "", rendered_h), hid))
            out.append(f'<h{lvl} id="{html_lib.escape(hid, quote=True)}">{rendered_h}</h{lvl}>')
            i += 1
            continue

        # Markdown pipe table
        if "|" in stripped and i + 1 < n and re.match(r"^\|?[\s:-]+\|[\s|:-]+$", lines[i + 1].strip()):
            header_cells = [c.strip() for c in stripped.strip("|").split("|")]
            i += 2
            body_rows: list[list[str]] = []
            while i < n and "|" in lines[i].strip() and lines[i].strip():
                body_rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            ths = "".join(f"<th>{_render_inline(c, current_file, docs_dir)}</th>" for c in header_cells)
            trs = []
            for row in body_rows:
                tds = "".join(f"<td>{_render_inline(c, current_file, docs_dir)}</td>" for c in row)
                trs.append(f"<tr>{tds}</tr>")
            out.append(
                f'<div class="gb-table-wrap"><table><thead><tr>{ths}</tr></thead><tbody>{"".join(trs)}</tbody></table></div>'
            )
            continue

        # Unordered or ordered list
        if re.match(r"^(\s*)([-*]|\d+\.)\s+", line):
            is_ol = bool(re.match(r"^\s*\d+\.\s+", line))
            tag = "ol" if is_ol else "ul"
            items_html: list[str] = []
            while i < n and re.match(r"^(\s*)([-*]|\d+\.)\s+", lines[i]):
                item_text = re.sub(r"^(\s*)([-*]|\d+\.)\s+", "", lines[i]).strip()
                items_html.append(f"<li>{_render_inline(item_text, current_file, docs_dir)}</li>")
                i += 1
            out.append(f"<{tag}>{''.join(items_html)}</{tag}>")
            continue

        # Paragraph (accumulate consecutive plain lines)
        para_lines: list[str] = []
        while i < n:
            cur = lines[i].strip()
            if (
                not cur
                or re.fullmatch(r"@@BLOCK(\d+)@@", cur)
                or cur in ("---", "***", "___")
                or re.match(r"^#{1,4}\s+", cur)
                or re.match(r"^([-*]|\d+\.)\s+", cur)
                or ("|" in cur and i + 1 < n and re.match(r"^\|?[\s:-]+\|[\s|:-]+$", lines[i + 1].strip()))
            ):
                break
            para_lines.append(cur)
            i += 1
        joined = " ".join(para_lines)
        out.append(f"<p>{_render_inline(joined, current_file, docs_dir)}</p>")

    html_result = "\n".join(out)
    # Substitute any @@BLOCKn@@ markers that might have appeared inline
    for idx, snippet in enumerate(stashed_blocks):
        html_result = html_result.replace(f"@@BLOCK{idx}@@", snippet)
    return html_result, page_title, toc


def render_local_gitbook_page(
    subpath: str,
    docs_dir: Path = DEFAULT_DOCS_DIR,
    upstream_url: str | None = None,
    fallback_reason: str | None = None,
) -> ProxyResponse:
    """Render a /docs page from local GitBook-synced Markdown (documentation/)."""
    clean = subpath.strip("/")

    # Serve local .gitbook/assets/* images if requested under /docs/.gitbook/assets/
    if clean.startswith(".gitbook/assets/"):
        asset_rel = clean[len(".gitbook/assets/") :]
        if "/" not in asset_rel and "\\" not in asset_rel and not asset_rel.startswith("."):
            asset_path = (docs_dir / ".gitbook" / "assets" / asset_rel).resolve()
            assets_root = (docs_dir / ".gitbook" / "assets").resolve()
            if asset_path.is_file() and asset_path.parent == assets_root:
                ext = asset_path.suffix.lower()
                ctype = {
                    ".png": "image/png",
                    ".svg": "image/svg+xml",
                    ".webp": "image/webp",
                    ".jpg": "image/jpeg",
                    ".jpeg": "image/jpeg",
                }.get(ext, "application/octet-stream")
                return ProxyResponse(
                    status=200,
                    body=asset_path.read_bytes(),
                    content_type=ctype,
                    headers={"X-MinerDNA-Docs-Source": "gitbook-local-asset"},
                    source="local_fallback",
                )

    nav_items = parse_gitbook_summary(docs_dir)
    doc_file, active_slug = _resolve_doc_file(clean, docs_dir)
    if doc_file is None:
        return ProxyResponse(
            status=404,
            body=b"<h1>404 - Documentation page not found</h1><p><a href='/docs'>Return to MinerDNA Docs</a></p>",
            content_type="text/html; charset=utf-8",
            headers={"X-MinerDNA-Docs-Source": "gitbook-local-fallback"},
            source="local_fallback",
        )

    raw_md = doc_file.read_text(encoding="utf-8", errors="replace")
    meta, body_md = _strip_frontmatter(raw_md)
    content_html, extracted_title, toc = _render_gitbook_markdown(body_md, doc_file, docs_dir)
    page_title = extracted_title or "MinerDNA Docs"
    page_desc = meta.get("description", "")

    # Build sidebar HTML grouped by section
    sidebar_parts: list[str] = []
    last_group: str | None = None
    active_idx = -1
    search_index: list[dict[str, str]] = []
    for idx, item in enumerate(nav_items):
        if item.group != last_group:
            if last_group is not None:
                sidebar_parts.append("</ul></div>")
            sidebar_parts.append(
                f'<div class="gb-nav-group"><div class="gb-nav-group-title">{html_lib.escape(item.group)}</div><ul>'
            )
            last_group = item.group
        href = DOCS_MOUNT_PREFIX if not item.slug else f"{DOCS_MOUNT_PREFIX}/{item.slug}"
        is_active = item.slug == active_slug
        if is_active:
            active_idx = idx
        cls = "gb-nav-link active" if is_active else "gb-nav-link"
        depth_cls = f" depth-{min(item.depth, 2)}"
        sidebar_parts.append(
            f'<li class="{depth_cls.strip()}"><a class="{cls}" href="{html_lib.escape(href, quote=True)}">{html_lib.escape(item.title)}</a></li>'
        )
        search_index.append({"title": item.title, "group": item.group, "href": href})
    if last_group is not None:
        sidebar_parts.append("</ul></div>")
    sidebar_html = "".join(sidebar_parts)

    # Prev / Next pagination
    prev_html = ""
    next_html = ""
    if 0 <= active_idx:
        if active_idx > 0:
            prev_item = nav_items[active_idx - 1]
            p_href = DOCS_MOUNT_PREFIX if not prev_item.slug else f"{DOCS_MOUNT_PREFIX}/{prev_item.slug}"
            prev_html = (
                f'<a class="gb-pager-card" href="{html_lib.escape(p_href, quote=True)}">'
                f'<span class="gb-pager-label">&larr; Previous</span>'
                f'<span class="gb-pager-title">{html_lib.escape(prev_item.title)}</span></a>'
            )
        if active_idx + 1 < len(nav_items):
            next_item = nav_items[active_idx + 1]
            n_href = DOCS_MOUNT_PREFIX if not next_item.slug else f"{DOCS_MOUNT_PREFIX}/{next_item.slug}"
            next_html = (
                f'<a class="gb-pager-card gb-pager-next" href="{html_lib.escape(n_href, quote=True)}">'
                f'<span class="gb-pager-label">Next &rarr;</span>'
                f'<span class="gb-pager-title">{html_lib.escape(next_item.title)}</span></a>'
            )

    toc_html = ""
    if toc:
        toc_links = "".join(
            f'<li class="toc-l{lvl}"><a href="#{html_lib.escape(hid, quote=True)}">{html_lib.escape(lbl)}</a></li>'
            for lvl, lbl, hid in toc
        )
        toc_html = f'<aside class="gb-toc"><div class="gb-toc-title">On this page</div><ul>{toc_links}</ul></aside>'

    banner_reason = html_lib.escape(fallback_reason or "Local GitBook-synced mirror active")
    import json as _json

    search_json = _json.dumps(search_index).replace("</", "<\\/")

    page_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html_lib.escape(page_title)} | MinerDNA Docs</title>
  <meta name="description" content="{html_lib.escape(page_desc, quote=True)}" />
  <link rel="icon" type="image/png" href="/static/minerdna-mark.png" />
  <style>
    :root {{
      color-scheme: light;
      --bg: #ffffff;
      --surface: #fafafa;
      --surface-hover: #f4f4f5;
      --border: #e4e4e7;
      --ink: #09090b;
      --ink-sec: #3f3f46;
      --ink-muted: #71717a;
      --accent: #18181b;
      --accent-soft: rgba(24, 24, 27, 0.06);
      --code-bg: #f4f4f5;
      --hint-info-bg: #f4f4f5;
      --hint-info-bd: #52525b;
      --hint-warn-bg: #fffbeb;
      --hint-warn-bd: #d97706;
      --hint-danger-bg: #fef2f2;
      --hint-danger-bd: #dc2626;
      --hint-success-bg: #f0fdf4;
      --hint-success-bd: #16a34a;
      --font-sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: "JetBrains Mono", ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    }}
    html.dark {{
      color-scheme: dark;
      --bg: #070708;
      --surface: #111114;
      --surface-hover: #18181c;
      --border: #27272c;
      --ink: #f4f4f5;
      --ink-sec: #d4d4d8;
      --ink-muted: #9ca3af;
      --accent: #f4f4f5;
      --accent-soft: rgba(244, 244, 245, 0.09);
      --code-bg: #141418;
      --hint-info-bg: #141418;
      --hint-info-bd: #a1a1aa;
      --hint-warn-bg: rgba(217, 119, 6, 0.12);
      --hint-warn-bd: #f59e0b;
      --hint-danger-bg: rgba(220, 38, 38, 0.14);
      --hint-danger-bd: #ef4444;
      --hint-success-bg: rgba(22, 163, 74, 0.12);
      --hint-success-bd: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--font-sans);
      line-height: 1.65;
      -webkit-font-smoothing: antialiased;
    }}
    a {{ color: var(--ink); text-decoration: underline; text-underline-offset: 3px; text-decoration-color: var(--border); }}
    a:hover {{ text-decoration-color: var(--ink); }}
    .gb-topbar {{
      position: sticky; top: 0; z-index: 40;
      height: 60px; padding: 0 24px;
      display: flex; align-items: center; justify-content: space-between; gap: 16px;
      background: color-mix(in srgb, var(--bg) 90%, transparent);
      backdrop-filter: blur(10px);
      border-bottom: 1px solid var(--border);
    }}
    .gb-topbar-left {{ display: flex; align-items: center; gap: 16px; min-width: 0; }}
    .gb-brand {{
      display: inline-flex; align-items: center; gap: 10px;
      text-decoration: none; font-weight: 700; font-size: 15px; letter-spacing: -0.02em;
    }}
    .gb-brand img {{ height: 24px; width: auto; display: block; }}
    .gb-logo-dark {{ display: none !important; }}
    html.dark .gb-logo-light {{ display: none !important; }}
    html.dark .gb-logo-dark {{ display: block !important; }}
    .gb-docs-pill {{
      font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px;
      background: var(--accent-soft); color: var(--ink-sec); border: 1px solid var(--border);
    }}
    .gb-search-wrap {{ position: relative; flex: 1; max-width: 360px; }}
    .gb-search-input {{
      width: 100%; height: 34px; padding: 0 12px; border-radius: 8px;
      border: 1px solid var(--border); background: var(--surface); color: var(--ink);
      font-size: 13px; font-family: inherit; outline: none;
    }}
    .gb-search-input:focus {{ border-color: var(--ink-muted); }}
    .gb-search-results {{
      position: absolute; top: 40px; left: 0; right: 0;
      background: var(--bg); border: 1px solid var(--border); border-radius: 10px;
      box-shadow: 0 14px 36px rgba(0,0,0,0.18); max-height: 320px; overflow-y: auto;
      display: none; z-index: 60; padding: 6px;
    }}
    .gb-search-results.open {{ display: block; }}
    .gb-search-item {{
      display: block; padding: 8px 10px; border-radius: 6px; text-decoration: none;
    }}
    .gb-search-item:hover {{ background: var(--surface-hover); }}
    .gb-search-item-title {{ display: block; font-size: 13px; font-weight: 600; color: var(--ink); }}
    .gb-search-item-group {{ display: block; font-size: 11px; color: var(--ink-muted); }}
    .gb-topbar-right {{ display: flex; align-items: center; gap: 12px; font-size: 13px; }}
    .gb-nav-btn {{
      text-decoration: none; color: var(--ink-sec); font-weight: 500;
      padding: 6px 10px; border-radius: 8px; border: 1px solid transparent;
    }}
    .gb-nav-btn:hover {{ background: var(--surface-hover); color: var(--ink); }}
    .gb-nav-btn-outline {{ border-color: var(--border); }}
    .gb-theme-btn {{
      height: 34px; width: 34px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--surface); color: var(--ink); cursor: pointer;
      display: inline-flex; align-items: center; justify-content: center; font-size: 14px;
    }}
    .gb-sync-bar {{
      font-size: 12px; color: var(--ink-sec); background: var(--surface);
      border-bottom: 1px solid var(--border); padding: 7px 24px;
      display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    }}
    .gb-layout {{
      max-width: 1440px; margin: 0 auto;
      display: grid; grid-template-columns: 272px minmax(0, 1fr) 220px;
      gap: 0; min-height: calc(100vh - 96px);
    }}
    .gb-sidebar {{
      border-right: 1px solid var(--border); padding: 20px 14px 28px;
      position: sticky; top: 60px; height: calc(100dvh - 60px);
      display: flex; flex-direction: column; justify-content: space-between; overflow-y: auto;
      contain: layout style;
    }}
    .gb-nav-group {{ margin-bottom: 18px; }}
    .gb-nav-group-title {{
      font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em;
      color: var(--ink-muted); padding: 4px 10px 6px;
    }}
    .gb-sidebar ul {{ list-style: none; margin: 0; padding: 0; }}
    .gb-sidebar li.depth-1 {{ padding-left: 14px; }}
    .gb-sidebar li.depth-2 {{ padding-left: 26px; }}
    .gb-nav-link {{
      display: block; padding: 6px 10px; border-radius: 7px; font-size: 13.5px;
      color: var(--ink-sec); text-decoration: none; line-height: 1.38; margin-bottom: 2px;
    }}
    .gb-nav-link:hover {{ background: var(--surface-hover); color: var(--ink); }}
    .gb-nav-link.active {{
      background: var(--accent-soft); color: var(--ink); font-weight: 600;
    }}
    .gb-powered {{
      margin-top: 20px; padding: 10px 12px; border-radius: 9px;
      border: 1px solid var(--border); background: var(--surface);
      display: flex; align-items: center; justify-content: space-between;
      text-decoration: none; font-size: 12px; color: var(--ink-sec); font-weight: 600;
    }}
    .gb-powered:hover {{ border-color: var(--ink-muted); color: var(--ink); }}
    .gb-main {{ padding: 36px 48px 64px; min-width: 0; max-width: 880px; }}
    .gb-main h1 {{ font-size: 32px; line-height: 1.2; letter-spacing: -0.03em; margin: 0 0 12px; }}
    .gb-desc {{ font-size: 16px; color: var(--ink-muted); margin: 0 0 26px; }}
    .gb-main h2 {{
      font-size: 21px; letter-spacing: -0.02em; margin: 34px 0 12px;
      padding-top: 10px; border-top: 1px solid var(--border);
    }}
    .gb-main h3 {{ font-size: 16.5px; margin: 24px 0 8px; }}
    .gb-main p {{ margin: 0 0 14px; color: var(--ink-sec); }}
    .gb-main ul, .gb-main ol {{ margin: 0 0 16px; padding-left: 22px; color: var(--ink-sec); }}
    .gb-main li {{ margin-bottom: 6px; }}
    .gb-main code {{
      font-family: var(--font-mono); font-size: 0.87em;
      background: var(--code-bg); padding: 2px 5px; border-radius: 5px; color: var(--ink);
    }}
    .gb-main pre {{
      background: var(--code-bg); border: 1px solid var(--border); border-radius: 10px;
      padding: 14px 16px; overflow-x: auto; margin: 16px 0;
    }}
    .gb-main pre code {{ background: transparent; padding: 0; font-size: 13px; }}
    .gb-main hr {{ border: 0; border-top: 1px solid var(--border); margin: 28px 0; }}
    .gb-card-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 14px; margin: 18px 0 24px;
    }}
    .gb-card {{
      display: flex; flex-direction: column; gap: 6px; padding: 16px 18px;
      border-radius: 11px; border: 1px solid var(--border); background: var(--surface);
      text-decoration: none; transition: border-color 0.15s ease, transform 0.15s ease;
    }}
    .gb-card:hover {{ border-color: var(--ink-muted); transform: translateY(-1px); }}
    .gb-card-title {{ font-size: 15px; font-weight: 700; color: var(--ink); }}
    .gb-card-desc {{ font-size: 13px; color: var(--ink-muted); line-height: 1.5; flex: 1; }}
    .gb-card-arrow {{ font-size: 12px; font-weight: 600; color: var(--ink); margin-top: 4px; }}
    .gb-hint {{
      border-left: 3px solid var(--hint-info-bd); background: var(--hint-info-bg);
      padding: 12px 16px; border-radius: 0 9px 9px 0; margin: 16px 0; font-size: 14px;
    }}
    .gb-hint p:last-child {{ margin-bottom: 0; }}
    .gb-hint-warning {{ border-left-color: var(--hint-warn-bd); background: var(--hint-warn-bg); }}
    .gb-hint-danger {{ border-left-color: var(--hint-danger-bd); background: var(--hint-danger-bg); }}
    .gb-hint-success {{ border-left-color: var(--hint-success-bd); background: var(--hint-success-bg); }}
    .gb-table-wrap {{ overflow-x: auto; margin: 16px 0 22px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
    th, td {{ text-align: left; padding: 9px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ font-weight: 600; color: var(--ink); background: var(--surface); }}
    td {{ color: var(--ink-sec); }}
    .gb-details {{
      border: 1px solid var(--border); border-radius: 10px; padding: 10px 14px;
      margin: 14px 0; background: var(--surface);
    }}
    .gb-details summary {{ cursor: pointer; font-weight: 600; font-size: 14px; color: var(--ink); }}
    .gb-details-body {{ margin-top: 10px; }}
    .gb-tabs {{ border: 1px solid var(--border); border-radius: 10px; overflow: hidden; margin: 16px 0; }}
    .gb-tab-bar {{ display: flex; border-bottom: 1px solid var(--border); background: var(--surface); overflow-x: auto; }}
    .gb-tab-btn {{
      border: 0; background: transparent; color: var(--ink-muted); padding: 9px 14px;
      font-size: 13px; font-weight: 600; cursor: pointer; border-bottom: 2px solid transparent;
    }}
    .gb-tab-btn.active {{ color: var(--ink); border-bottom-color: var(--ink); }}
    .gb-tab-panel {{ display: none; padding: 14px 16px; }}
    .gb-tab-panel.active {{ display: block; }}
    .gb-stepper {{ margin: 18px 0; display: flex; flex-direction: column; gap: 14px; }}
    .gb-step {{ display: grid; grid-template-columns: 28px 1fr; gap: 12px; align-items: start; }}
    .gb-step-num {{
      width: 28px; height: 28px; border-radius: 999px; background: var(--accent-soft);
      border: 1px solid var(--border); display: flex; align-items: center; justify-content: center;
      font-size: 12px; font-weight: 700;
    }}
    .gb-pager {{
      display: grid; grid-template-columns: 1fr 1fr; gap: 14px;
      margin-top: 40px; padding-top: 24px; border-top: 1px solid var(--border);
    }}
    .gb-pager-card {{
      display: flex; flex-direction: column; gap: 4px; padding: 14px 16px;
      border-radius: 10px; border: 1px solid var(--border); text-decoration: none;
    }}
    .gb-pager-card:hover {{ border-color: var(--ink-muted); background: var(--surface); }}
    .gb-pager-next {{ text-align: right; }}
    .gb-pager-label {{ font-size: 11.5px; color: var(--ink-muted); font-weight: 600; }}
    .gb-pager-title {{ font-size: 14px; font-weight: 600; color: var(--ink); }}
    .gb-toc {{
      padding: 28px 18px; position: sticky; top: 60px; height: calc(100vh - 60px);
      overflow-y: auto; border-left: 1px solid var(--border); font-size: 12.5px;
    }}
    .gb-toc-title {{ font-weight: 700; color: var(--ink-muted); text-transform: uppercase; font-size: 11px; letter-spacing: 0.05em; margin-bottom: 10px; }}
    .gb-toc ul {{ list-style: none; padding: 0; margin: 0; }}
    .gb-toc li {{ margin-bottom: 6px; }}
    .gb-toc li.toc-l3 {{ padding-left: 12px; }}
    .gb-toc a {{ color: var(--ink-muted); text-decoration: none; }}
    .gb-toc a:hover {{ color: var(--ink); }}
    @media (max-width: 1140px) {{
      .gb-layout {{ grid-template-columns: 250px minmax(0, 1fr); }}
      .gb-toc {{ display: none; }}
    }}
    @media (max-width: 820px) {{
      .gb-topbar {{ height: auto; padding: 10px 14px; flex-wrap: wrap; gap: 10px; }}
      .gb-topbar-left {{ flex: 1 1 auto; gap: 8px; }}
      .gb-brand img {{ height: 20px; }}
      .gb-search-wrap {{ order: 3; flex: 1 1 100%; max-width: none; }}
      .gb-sync-bar {{ padding: 8px 14px; font-size: 11.5px; }}
      .gb-layout {{ grid-template-columns: 1fr; }}
      .gb-sidebar {{ position: static; height: auto; border-right: 0; border-bottom: 1px solid var(--border); padding: 14px; }}
      .gb-main {{ padding: 20px 16px 40px; }}
      .gb-main h1 {{ font-size: 24px; }}
      .gb-pager {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <script>
    try {{
      var _siteDark = localStorage.getItem("minerdna-theme") === "dark";
      if (_siteDark) document.documentElement.classList.add("dark");
      localStorage.setItem("theme", _siteDark ? "dark" : "light");
    }} catch (_e) {{}}
  </script>
  <header class="gb-topbar">
    <div class="gb-topbar-left">
      <a class="gb-brand" href="/" title="Back to MinerDNA Landing Page">
        <img class="gb-logo-light" src="/docs/.gitbook/assets/minerdna-header-logo.png" alt="MinerDNA" />
        <img class="gb-logo-dark" src="/docs/.gitbook/assets/minerdna-header-logo-dark.png" alt="MinerDNA" />
        <span class="gb-docs-pill">Docs</span>
      </a>
      <a id="minerdna-docs-back-btn" class="gb-nav-btn gb-nav-btn-outline" href="/">&larr; Back to Home</a>
    </div>
    <div class="gb-search-wrap">
      <input type="search" id="gb-search" class="gb-search-input" placeholder="Search MinerDNA documentation..." autocomplete="off" />
      <div id="gb-search-results" class="gb-search-results"></div>
    </div>
    <div class="gb-topbar-right">
      <a class="gb-nav-btn gb-nav-btn-outline" href="{GITBOOK_REPO_URL}" target="_blank" rel="noopener noreferrer">GitHub</a>
      <button type="button" id="gb-theme-toggle" class="gb-theme-btn" title="Toggle theme" aria-label="Toggle dark mode">&#9680;</button>
    </div>
  </header>
  <div class="gb-sync-bar">
    <span><strong>GitBook Sync Mode:</strong> {banner_reason}. Publish on GitBook &amp; set <code>MINERDNA_GITBOOK_URL</code> (or configure subdirectory <code>/docs</code>) to stream live GitBook hosting directly here.</span>
    <a href="{GITBOOK_APP_URL}" target="_blank" rel="noopener noreferrer">Open GitBook Dashboard &rarr;</a>
  </div>
  <div class="gb-layout">
    <nav class="gb-sidebar" aria-label="Documentation navigation">
      <div>{sidebar_html}</div>
      <a class="gb-powered" href="{GITBOOK_APP_URL}" target="_blank" rel="noopener noreferrer">
        <span>Powered by GitBook</span>
        <span>&nearr;</span>
      </a>
    </nav>
    <main class="gb-main">
      {f'<p class="gb-desc">{html_lib.escape(page_desc)}</p>' if page_desc and '<h1' not in content_html[:80] else ''}
      {content_html}
      <div class="gb-pager">
        <div>{prev_html}</div>
        <div>{next_html}</div>
      </div>
    </main>
    {toc_html}
  </div>
  <script>
    (function () {{
      var backBtn = document.getElementById("minerdna-docs-back-btn");
      if (backBtn) {{
        var LABELS = {{"/": "Home", "/services": "Services", "/investigate": "Investigate", "/inspect": "Inspect", "/era-index": "Era Index", "/guide/investigate": "Investigate Guide", "/guide/inspect": "Inspect Guide", "/guide/era-index": "Era Index Guide"}};
        var info = null;
        try {{
          if (document.referrer) {{
            var u = new URL(document.referrer);
            if (u.origin === window.location.origin) {{
              var p = (u.pathname || "/").replace(/\/+$/, "") || "/";
              if (p !== "/docs" && p.indexOf("/docs/") !== 0) {{
                info = {{ path: p + (u.search || ""), label: LABELS[p] || "MinerDNA" }};
                sessionStorage.setItem("minerdna-docs-return", JSON.stringify(info));
              }}
            }}
          }}
          if (!info) {{
            var raw = sessionStorage.getItem("minerdna-docs-return");
            if (raw) info = JSON.parse(raw);
          }}
        }} catch (_e) {{}}
        if (info && info.path && info.path.charAt(0) === "/" && info.path.indexOf("/docs") !== 0) {{
          backBtn.href = info.path;
          backBtn.textContent = "\u2190 Back to " + (info.label || "Home");
        }}
      }}
      var btn = document.getElementById("gb-theme-toggle");
      if (btn) {{
        btn.addEventListener("click", function () {{
          var dark = document.documentElement.classList.toggle("dark");
          try {{
            localStorage.setItem("minerdna-theme", dark ? "dark" : "light");
            localStorage.setItem("theme", dark ? "dark" : "light");
          }} catch (_e) {{}}
        }});
      }}
      document.querySelectorAll(".gb-tabs").forEach(function (wrap) {{
        wrap.querySelectorAll(".gb-tab-btn").forEach(function (b) {{
          b.addEventListener("click", function () {{
            var idx = b.getAttribute("data-tab-idx");
            wrap.querySelectorAll(".gb-tab-btn").forEach(function (x) {{ x.classList.toggle("active", x.getAttribute("data-tab-idx") === idx); }});
            wrap.querySelectorAll(".gb-tab-panel").forEach(function (p) {{ p.classList.toggle("active", p.getAttribute("data-tab-idx") === idx); }});
          }});
        }});
      }});
      var pages = {search_json};
      var input = document.getElementById("gb-search");
      var box = document.getElementById("gb-search-results");
      if (input && box) {{
        input.addEventListener("input", function () {{
          var q = (input.value || "").trim().toLowerCase();
          if (!q) {{ box.classList.remove("open"); box.innerHTML = ""; return; }}
          var hits = pages.filter(function (p) {{
            return p.title.toLowerCase().indexOf(q) !== -1 || p.group.toLowerCase().indexOf(q) !== -1;
          }}).slice(0, 8);
          var esc = function (s) {{
            return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
          }};
          box.innerHTML = hits.length
            ? hits.map(function (h) {{
                return '<a class="gb-search-item" href="' + esc(h.href) + '"><span class="gb-search-item-title">' + esc(h.title) + '</span><span class="gb-search-item-group">' + esc(h.group) + '</span></a>';
              }}).join("")
            : '<div style="padding:10px;font-size:12.5px;color:var(--ink-muted)">No matching pages.</div>';
          box.classList.add("open");
        }});
        document.addEventListener("click", function (ev) {{
          if (!box.contains(ev.target) && ev.target !== input) box.classList.remove("open");
        }});
      }}
    }})();
  </script>
  <script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js" defer onload="if(window.mermaid){{mermaid.initialize({{startOnLoad:true,theme:document.documentElement.classList.contains('dark')?'dark':'neutral'}});}}"></script>
</body>
</html>
"""
    return ProxyResponse(
        status=200,
        body=page_html.encode("utf-8"),
        content_type="text/html; charset=utf-8",
        headers={"X-MinerDNA-Docs-Source": "gitbook-local-fallback"},
        source="local_fallback",
    )


def handle_docs_request(
    method: str,
    req_path: str,
    query: str,
    req_headers: dict[str, str],
    req_body: bytes | None = None,
    gitbook_url: str | None = None,
    docs_dir: Path = DEFAULT_DOCS_DIR,
) -> ProxyResponse:
    """Serve /docs (and GitBook internal asset paths) via live GitBook proxy with synced fallback."""
    # Always serve local .gitbook/assets/* directly if present when requested via /docs/.gitbook/assets/
    if method.upper() in ("GET", "HEAD") and req_path.startswith(f"{DOCS_MOUNT_PREFIX}/.gitbook/assets/"):
        return render_local_gitbook_page(
            req_path[len(DOCS_MOUNT_PREFIX) :],
            docs_dir=docs_dir,
            upstream_url=gitbook_url,
        )

    upstream = resolve_gitbook_upstream(gitbook_url)
    fallback_reason: str | None = None
    if upstream:
        proxied, reason = proxy_gitbook_request(
            method=method,
            req_path=req_path,
            query=query,
            req_headers=req_headers,
            req_body=req_body,
            upstream_base=upstream,
        )
        if proxied is not None:
            return proxied
        fallback_reason = reason
    else:
        fallback_reason = "Offline local GitBook mode enabled"

    if req_path == DOCS_MOUNT_PREFIX or req_path.startswith(DOCS_MOUNT_PREFIX + "/"):
        subpath = req_path[len(DOCS_MOUNT_PREFIX) :]
        return render_local_gitbook_page(
            subpath=subpath,
            docs_dir=docs_dir,
            upstream_url=upstream,
            fallback_reason=fallback_reason,
        )

    return ProxyResponse(
        status=404,
        body=b"Not found",
        content_type="text/plain; charset=utf-8",
        headers={},
        source="local_fallback",
    )
