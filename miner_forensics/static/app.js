/* MinerDNA Web UI — Minimalist White & Fancy Black Workspace + Interactive Bubble Graph */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const MAX_WALLETS = 200;
  const THEME_STORAGE_KEY = "minerdna-theme";
  const VENOM_MASK_1_URL = "/static/venom-tendrils.webp";
  const VENOM_MASK_2_URL = "/static/venom-droplets.webp";

  function preloadMask(url) {
    return new Promise(function (resolve) {
      const img = new Image();
      img.src = url;
      if (typeof img.decode === "function") {
        img.decode().then(resolve, resolve);
      } else {
        img.onload = resolve;
        img.onerror = resolve;
      }
    });
  }

  const masksReadyPromise = Promise.all([
    preloadMask(VENOM_MASK_1_URL),
    preloadMask(VENOM_MASK_2_URL),
  ]);

  const faviconEl = document.getElementById("app-favicon");
  const LIGHT_FAVICON_URI = faviconEl ? faviconEl.getAttribute("href") : "";
  const darkLogoSample = document.querySelector(".brand-logo-dark");
  const DARK_FAVICON_URI = darkLogoSample ? darkLogoSample.getAttribute("src") : LIGHT_FAVICON_URI;

  function applyMatrixCellTheme(td, score, isDark) {
    const ratio = Math.max(0, Math.min(1, Number(score || 0) / 100));
    if (isDark) {
      const lum = Math.round(17 + ratio * 227);
      td.style.backgroundColor = "rgb(" + lum + "," + lum + "," + lum + ")";
      td.style.color = score >= 58 ? "#070708" : "#f4f4f5";
    } else {
      const lum = Math.round(255 - ratio * 235);
      td.style.backgroundColor = "rgb(" + lum + "," + lum + "," + lum + ")";
      td.style.color = score >= 52 ? "#ffffff" : "#0a0a0a";
    }
  }

  function syncMatrixHeatmapTheme(isDark) {
    document.querySelectorAll(".matrix-cell[data-score]").forEach(function (td) {
      applyMatrixCellTheme(td, Number(td.getAttribute("data-score") || 0), isDark);
    });
  }

  function applyThemeDom(isDark) {
    document.documentElement.classList.toggle("dark", isDark);
    const mode = isDark ? "dark" : "light";
    try {
      localStorage.setItem(THEME_STORAGE_KEY, mode);
      localStorage.setItem("theme", mode);
    } catch (_e) {}
    document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", isDark ? "true" : "false");
      btn.setAttribute("title", isDark ? "Switch to Light Mode" : "Switch to Dark Mode");
    });
    if (faviconEl) {
      const nextFav = isDark ? DARK_FAVICON_URI : LIGHT_FAVICON_URI;
      if (nextFav) faviconEl.setAttribute("href", nextFav);
    }
    syncMatrixHeatmapTheme(isDark);
  }

  let isThemeTransitioning = false;

  async function toggleTheme(ev) {
    if (isThemeTransitioning) return;
    const triggerEl = ev && ev.currentTarget ? ev.currentTarget : null;
    const rect = triggerEl && triggerEl.getBoundingClientRect
      ? triggerEl.getBoundingClientRect()
      : { left: window.innerWidth - 40, top: 28, width: 32, height: 32 };
    const ox = rect.left + rect.width / 2;
    const oy = rect.top + rect.height / 2;

    const nextIsDark = !document.documentElement.classList.contains("dark");
    const reducedMotion =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (typeof document.startViewTransition !== "function" || reducedMotion) {
      applyThemeDom(nextIsDark);
      return;
    }

    isThemeTransitioning = true;
    const root = document.documentElement;
    try {
      await masksReadyPromise;
      const maxCorner = Math.hypot(
        Math.max(ox, window.innerWidth - ox),
        Math.max(oy, window.innerHeight - oy)
      );
      const s1End = Math.ceil(maxCorner * 4.6);
      const s2End = Math.ceil(maxCorner * 5.2);
      const s3End = Math.ceil(maxCorner * 4.4);
      const s1Mid = Math.ceil(s1End * 0.46);
      const s2Mid = Math.ceil(s2End * 0.55);
      const s3Mid = Math.ceil(s3End * 0.12);

      const pos = function (s1, s2, s3) {
        return (
          (ox - s1 / 2).toFixed(1) + "px " + (oy - s1 / 2).toFixed(1) + "px, " +
          (ox - s2 / 2).toFixed(1) + "px " + (oy - s2 / 2).toFixed(1) + "px, " +
          (ox - s3 / 2).toFixed(1) + "px " + (oy - s3 / 2).toFixed(1) + "px"
        );
      };
      const size = function (s1, s2, s3) {
        return s1 + "px " + s1 + "px, " + s2 + "px " + s2 + "px, " + s3 + "px " + s3 + "px";
      };

      const sz0 = size(0, 0, 0);
      const p0 = pos(0, 0, 0);
      const szMid = size(s1Mid, s2Mid, s3Mid);
      const pMid = pos(s1Mid, s2Mid, s3Mid);
      const szEnd = size(s1End, s2End, s3End);
      const pEnd = pos(s1End, s2End, s3End);

      root.style.setProperty("--venom-mask-1", 'url("' + VENOM_MASK_1_URL + '")');
      root.style.setProperty("--venom-mask-2", 'url("' + VENOM_MASK_2_URL + '")');
      root.classList.add("venom-transition");

      const transition = document.startViewTransition(function () {
        applyThemeDom(nextIsDark);
      });

      await transition.ready;
      root.animate(
        [
          { maskSize: sz0, maskPosition: p0, offset: 0 },
          { maskSize: szMid, maskPosition: pMid, offset: 0.55 },
          { maskSize: szEnd, maskPosition: pEnd, offset: 1 },
        ],
        {
          duration: 2400,
          easing: "cubic-bezier(0.28, 0.68, 0.32, 1)",
          pseudoElement: "::view-transition-new(root)",
          fill: "forwards",
        }
      );
      await transition.finished.catch(function () {});
    } catch (_err) {
      applyThemeDom(nextIsDark);
    } finally {
      root.classList.remove("venom-transition");
      isThemeTransitioning = false;
    }
  }

  /* ── Shared DOM & Formatting Helpers ───────────────────────────────────── */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  /* ── Universal Smooth Drawer Physics for All <details> Elements ───────── */
  const detailsDrawerAnims = new WeakMap();

  function prefersReducedMotion() {
    return Boolean(
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function cancelDetailsDrawerAnim(det) {
    const running = detailsDrawerAnims.get(det);
    if (running) {
      running.forEach(function (anim) {
        try { anim.cancel(); } catch (_e) {}
      });
      detailsDrawerAnims.delete(det);
    }
  }

  function animateDetailsDrawer(det, shouldOpen) {
    if (!det) return;
    const summary = det.querySelector ? det.querySelector(":scope > summary") || det.querySelector("summary") : null;
    if (!summary || typeof det.animate !== "function" || prefersReducedMotion()) {
      det.classList.remove("is-drawer-animating", "is-drawer-closing");
      det.style.height = "";
      det.style.overflow = "";
      det.open = Boolean(shouldOpen);
      return;
    }

    const contentNodes = [];
    for (let i = 0; i < det.children.length; i += 1) {
      if (det.children[i] !== summary) contentNodes.push(det.children[i]);
    }

    cancelDetailsDrawerAnim(det);
    const cs = window.getComputedStyle ? window.getComputedStyle(det) : null;
    const borderY = cs
      ? (parseFloat(cs.borderTopWidth) || 0) + (parseFloat(cs.borderBottomWidth) || 0)
      : 0;
    const padY = cs
      ? (parseFloat(cs.paddingTop) || 0) + (parseFloat(cs.paddingBottom) || 0)
      : 0;

    if (shouldOpen) {
      const startHeight = det.offsetHeight || (summary.offsetHeight + borderY + padY);
      det.classList.remove("is-drawer-closing");
      det.classList.add("is-drawer-animating");
      det.style.overflow = "hidden";
      det.style.height = startHeight + "px";
      det.open = true;

      const endHeight = det.scrollHeight + borderY;
      const anims = [];
      const hAnim = det.animate(
        [{ height: startHeight + "px" }, { height: endHeight + "px" }],
        { duration: 340, easing: "cubic-bezier(0.22, 1, 0.36, 1)", fill: "forwards" }
      );
      anims.push(hAnim);

      contentNodes.forEach(function (node) {
        if (typeof node.animate === "function") {
          anims.push(
            node.animate(
              [
                { transform: "translateY(-10px)", opacity: 0 },
                { transform: "translateY(0)", opacity: 1 },
              ],
              { duration: 320, easing: "cubic-bezier(0.22, 1, 0.36, 1)", fill: "both" }
            )
          );
        }
      });

      detailsDrawerAnims.set(det, anims);
      hAnim.onfinish = function () {
        cancelDetailsDrawerAnim(det);
        det.style.height = "";
        det.style.overflow = "";
        det.classList.remove("is-drawer-animating", "is-drawer-closing");
      };
      hAnim.oncancel = function () {
        det.classList.remove("is-drawer-animating");
      };
    } else {
      if (!det.open) return;
      const startHeight = det.offsetHeight;
      const endHeight = summary.offsetHeight + borderY + padY;
      det.classList.add("is-drawer-animating", "is-drawer-closing");
      det.style.overflow = "hidden";
      det.style.height = startHeight + "px";

      const anims = [];
      const hAnim = det.animate(
        [{ height: startHeight + "px" }, { height: endHeight + "px" }],
        { duration: 270, easing: "cubic-bezier(0.4, 0, 0.2, 1)", fill: "forwards" }
      );
      anims.push(hAnim);

      contentNodes.forEach(function (node) {
        if (typeof node.animate === "function") {
          anims.push(
            node.animate(
              [
                { transform: "translateY(0)", opacity: 1 },
                { transform: "translateY(-8px)", opacity: 0 },
              ],
              { duration: 230, easing: "cubic-bezier(0.4, 0, 0.2, 1)", fill: "both" }
            )
          );
        }
      });

      detailsDrawerAnims.set(det, anims);
      hAnim.onfinish = function () {
        cancelDetailsDrawerAnim(det);
        det.open = false;
        det.style.height = "";
        det.style.overflow = "";
        det.classList.remove("is-drawer-animating", "is-drawer-closing");
      };
      hAnim.oncancel = function () {
        det.classList.remove("is-drawer-animating", "is-drawer-closing");
      };
    }
  }

  document.addEventListener("click", function (ev) {
    const target = ev.target;
    if (!target || typeof target.closest !== "function") return;
    if (target.closest("a, button, input, select, textarea")) return;
    const summary = target.closest("summary");
    if (!summary) return;
    const det = summary.parentElement;
    if (!det || det.tagName !== "DETAILS") return;
    ev.preventDefault();
    const isClosingNow = det.classList.contains("is-drawer-closing");
    const shouldOpen = !det.open || isClosingNow;
    animateDetailsDrawer(det, shouldOpen);
  });

  function shortAddr(s, maxLen) {
    const str = String(s || "");
    const lim = maxLen || 20;
    if (str.length <= lim) return str;
    return str.slice(0, 7) + ".." + str.slice(-5);
  }

  function fmtTs(unixSec) {
    if (unixSec === null || unixSec === undefined) return "n/a";
    const d = new Date(Number(unixSec) * 1000);
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function arrayBufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    const parts = [];
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunk)));
    }
    return btoa(parts.join(""));
  }

  function makeCopyBtn(textToCopy) {
    const btn = el("button", "btn-tiny", "Copy");
    btn.type = "button";
    btn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(String(textToCopy)).then(function () {
          btn.textContent = "Copied";
          setTimeout(function () {
            btn.textContent = "Copy";
          }, 1200);
        });
      }
    });
    return btn;
  }

  function formatEntityAttribution(attr) {
    if (!attr) return null;
    const base = attr.address_label
      ? attr.entity_name + " \u2014 " + attr.address_label
      : attr.entity_name;
    const src = attr.source || "Arkham";
    const w = attr.source_wallet || "unknown";
    return base + " (fetched from " + src + " \u2014 wallet: " + w + ")";
  }

  function buildArkhamEntityUrl(attr) {
    if (!attr) return null;
    if (attr.entity_id && String(attr.entity_id).trim()) {
      return "https://intel.arkm.com/explorer/entity/" + encodeURIComponent(String(attr.entity_id).trim());
    }
    const rawName = String(attr.entity_name || "").trim();
    if (rawName) {
      const slug = rawName
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "");
      if (slug) {
        return "https://intel.arkm.com/explorer/entity/" + encodeURIComponent(slug);
      }
    }
    const sw = String(attr.source_wallet || "").trim();
    if (sw && !sw.startsWith("block:")) {
      return "https://intel.arkm.com/explorer/address/" + encodeURIComponent(sw);
    }
    return null;
  }

  function buildArkhamAddressUrl(targetId, wallet) {
    const tid = String(targetId || "").trim();
    if (tid && !tid.startsWith("block:")) {
      return "https://intel.arkm.com/explorer/address/" + encodeURIComponent(tid);
    }
    const blocks = wallet && wallet.mined_blocks ? wallet.mined_blocks : [];
    if (blocks.length && blocks[0].payout_addresses && blocks[0].payout_addresses.length) {
      return "https://intel.arkm.com/explorer/address/" + encodeURIComponent(String(blocks[0].payout_addresses[0]).trim());
    }
    return null;
  }

  function dedupEntityAttributions(list) {
    const seen = new Map();
    (list || []).forEach(function (attr) {
      if (!attr || !attr.entity_name) return;
      const key = String(attr.entity_id || attr.entity_name).trim().toLowerCase();
      if (!seen.has(key)) {
        seen.set(key, attr);
      }
    });
    return Array.from(seen.values());
  }

  function formatClusterAttribution(ca) {
    if (!ca || !ca.attributions || !ca.attributions.length) return null;
    const grouped = new Map();
    ca.attributions.forEach(function (attr) {
      const src = attr.source || "Arkham";
      const nameKey = String(attr.entity_name || "").trim().toLowerCase();
      const key = src + "::" + nameKey;
      if (!grouped.has(key)) {
        grouped.set(key, {
          displayName: String(attr.entity_name || "").trim(),
          source: src,
          entries: [],
          seenWallets: new Set(),
        });
      }
      const grp = grouped.get(key);
      const w = String(attr.source_wallet || "").trim();
      if (w && !grp.seenWallets.has(w)) {
        grp.seenWallets.add(w);
        grp.entries.push({ wallet: w, label: attr.address_label ? String(attr.address_label).trim() : null });
      }
    });

    const parts = [];
    grouped.forEach(function (grp) {
      const wallets = grp.entries.map(function (e) { return e.wallet; });
      const labels = grp.entries.map(function (e) { return e.label; }).filter(Boolean);
      let display = grp.displayName;
      if (labels.length && new Set(labels).size === 1 && grp.entries.every(function (e) { return e.label === labels[0]; })) {
        display += " \u2014 " + labels[0];
      }
      if (wallets.length === 1) {
        parts.push(display + " (fetched from " + grp.source + " \u2014 wallet: " + wallets[0] + ")");
      } else {
        parts.push(display + " (fetched from " + grp.source + " \u2014 wallets: " + wallets.join(", ") + ")");
      }
    });

    if (!parts.length) return null;
    let joined = parts.join(" vs. ");
    if (ca.conflict) joined += " [CONFLICTING ENTITIES]";
    return joined;
  }

  function makeScorePill(score, labelText) {
    if (score === null || score === undefined) {
      return el("span", "pill pill-muted", labelText || "N/A");
    }
    const n = Number(score);
    const cls = n >= 75 ? "pill pill-solid" : n >= 45 ? "pill pill-outline" : "pill pill-muted";
    return el("span", cls, labelText || n.toFixed(1) + "/100");
  }

  function showError(boxId, message) {
    const box = document.getElementById(boxId);
    box.textContent = message;
    box.classList.remove("hidden");
  }

  function hideError(boxId) {
    const box = document.getElementById(boxId);
    box.classList.add("hidden");
    box.textContent = "";
  }

  function setButtonLoading(btn, statusNode, loading, idleText, busyText) {
    clearNode(btn);
    if (loading) {
      btn.disabled = true;
      btn.appendChild(el("span", "spinner"));
      btn.appendChild(el("span", "", busyText || "Analyzing..."));
      if (statusNode) statusNode.textContent = busyText || "Running on-chain queries...";
    } else {
      btn.disabled = false;
      btn.textContent = idleText;
      if (statusNode) statusNode.textContent = "";
    }
  }

  async function apiJson(url, options) {
    const resp = await fetch(url, options);
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_e) {
      const parseErr = new Error("Invalid server response (" + resp.status + ")");
      parseErr.status = resp.status;
      throw parseErr;
    }
    if (!resp.ok) {
      const httpErr = new Error(data.error || "Request failed with HTTP " + resp.status);
      httpErr.status = resp.status;
      throw httpErr;
    }
    return data;
  }

  /* ── Mode Intro Pop-ups, Services Overview & Technical Guide Subpages ─── */
  const MODE_GUIDES = {
    compare: {
      modeKey: "compare",
      name: "Investigate",
      route: "/investigate",
      guideRoute: "/guide/investigate",
      docsRoute: "/docs/services/investigate-mode",
      eyebrow: "MODE 01 \u00b7 MULTI-WALLET FORENSICS",
      brief:
        "Use Investigate Mode to determine whether multiple Bitcoin wallets or mined blocks belong to the same miner or entity. Compare 2 to 200 addresses or blocks across 18 independent forensic signals to uncover shared hardware rigs and connected clusters.",
      serviceSummary:
        "Investigate Mode compares 2 to 200 Bitcoin addresses or mined blocks across 18 independent hardware, software, and dust-immune transaction-graph checks to determine whether multiple wallets belong to the same miner or entity. It clusters correlated targets into an interactive bubble network with optional Arkham OSINT provenance and exports clean PDF, HTML, and JSON reports.",
      highlights: [
        "Tests hardware nonces, pre-BIP34 RANSAC CPU extraNonce slopes, coinbase templates, and K-hop on-chain flow.",
        "Groups correlated targets into clusters with interactive bubble network inspection and Arkham OSINT links.",
        "Exports signed-off PDF, standalone HTML, and structured JSON reports."
      ],
      lead:
        "Investigate Mode decomposes every unique pair of targets across 11 miner-layer hardware/software signals and 7 dust-filtered on-chain transaction-graph signals, blending them with strict false-positive guardrails before clustering correlated entities.",
      kpis: [
        { val: "18 Checks", lbl: "7 Hardware + 4 Software + 7 On-Chain" },
        { val: "2 \u2013 200", lbl: "Wallets or block:<height> targets per run" },
        { val: "55% / 45%", lbl: "Decomposed Miner / Strong On-Chain blend" },
        { val: ">= 65.0", lbl: "Default similarity threshold for clustering" },
        { val: "<= 62.0 Cap", lbl: "Single-block 0-tx information ceiling" },
        { val: "77 Tests", lbl: "75 offline + 2 live mainnet tests passing" }
      ],
      sections: [
        {
          title: "1. Watchlist Input, Batch Import & Scope",
          intro: "Build watchlists progressively inside the collapsible wallet dropdown or upload Excel/JSON files.",
          bullets: [
            [{ text: "Accepts " }, { code: "2..200" }, { text: " targets mixing P2PKH (" }, { code: "1..." }, { text: "), P2SH (" }, { code: "3..." }, { text: "), SegWit (" }, { code: "bc1q..." }, { text: "), Taproot (" }, { code: "bc1p..." }, { text: "), and coinbase height tokens (" }, { code: "block:<height>" }, { text: ")." }],
            [{ text: "Supports drag-and-drop " }, { code: ".xlsx" }, { text: " & " }, { code: ".json" }, { text: " import via " }, { code: "POST /api/import-wallets" }, { text: " plus instant Quick Tests on historical miner presets." }],
            [{ text: "Optional " }, { code: "Arkham Entity Names (OSINT)" }, { text: " enriches wallet and cluster attributions with exact source-wallet provenance while never modifying correlation scores." }]
          ]
        },
        {
          title: "2. Three-Layer Pairwise Forensics & Single-Block Upgrades",
          intro: "Every unique pair is scored across independent hardware, template, and graph modules — including zero-tx single-block methods.",
          bullets: [
            [{ text: "Hardware & Timing (" }, { code: "7 checks" }, { text: "): header nonces with Bayesian Patoshi LRs, hex nibbles, CPU/GPU byte-order, pre-BIP34 " }, { code: "extraNonce" }, { text: " slopes, Track-Level Cohort Expansion (" }, { code: "N=1 -> N=20+" }, { text: ") with unsynced RTC crystal-drift extrapolation, two-sided neighbor-bracket clock outlier detection, and inter-block timing." }],
            [{ text: "Mining Software (" }, { code: "4 checks" }, { text: "): BIP9/BIP320 version-rolling bitmasks, coinbase tags, AuxPoW tree geometry, non-minimal push opcodes, BIP141 witness reserved values, unspent P2PK pubkey reuse/format, and intra-block transaction-ordering & fee-claim policy." }],
            [{ text: "On-Chain Graph & Behavior (" }, { code: "7 checks" }, { text: "): dust-filtered CIOH, hub-guarded 2\u20134 hop peel chains, ECDSA DER signatures, synchronized dormant wakes, 5-chain fork/airdrop reuse (" }, { code: "BCH / BSV / XEC / CLAM / BTG" }, { text: "), circadian sleep, and tx habits." }]
          ]
        },
        {
          title: "3. Decomposed Scoring & Guardrails",
          intro: "Calibrated blending prevents weak software defaults, single-block coincidences, or dusting attacks from triggering false merges.",
          bullets: [
            [{ text: "Computes " }, { code: "miner_score" }, { text: " and " }, { code: "onchain_score" }, { text: " independently; supporting habits alone are capped at " }, { code: "55.0" }, { text: " (or " }, { code: "+-5.0" }, { text: " pts alongside hardware)." }],
            [{ text: "Applies an era-gap cap (" }, { code: "<= 35.0" }, { text: ") across " }, { code: "> 5 year" }, { text: " gaps, a Single-Block Information Ceiling (" }, { code: "<= 62.0" }, { text: ", low confidence) on uncorroborated 1-block 0-tx pairs, plus CoinJoin, " }, { code: "<50k sat" }, { text: " dust, and high-degree hub shields." }]
          ]
        },
        {
          title: "4. Local Node, Era Index & Automated Verification (77 Tests)",
          intro: "Accelerate deep investigations locally and verify every forensic invariant against MinerDNA's automated test suite.",
          bullets: [
            [{ text: "Attach a local " }, { code: "era_index.sqlite" }, { text: " archive to satisfy pre-BIP34 neighbor clouds, two-sided " }, { code: "h-1/h+1" }, { text: " clock brackets, and cohort expansion in milliseconds with zero external API calls." }],
            [{ text: "Optionally route lookups through private " }, { code: "Esplora" }, { text: ", " }, { code: "Electrum" }, { text: ", or " }, { code: "Bitcoin Core RPC" }, { text: " backends for high-throughput batch runs." }],
            [{ text: "Verified by " }, { code: "77 automated tests" }, { text: " (" }, { code: "75 offline" }, { text: " unit, branch-coverage, single-block/RTC, fork/protobuf, web UI & adversarial tests + " }, { code: "2 live mainnet" }, { text: " calibration tests via " }, { code: "pytest" }, { text: ")." }]
          ]
        }
      ],
      deepHeading: "Technical Deep Dive: All 18 Pairwise Checks & Scoring Architecture",
      deepSub: "Expand any dropdown below to inspect exact algorithms, statistical thresholds, accuracy profiles, and known drawbacks.",
      deepGroups: [
        {
          title: "Miner Hardware & Timing Checks (7 Checks)",
          items: [
            {
              title: "1. Nonce Patterns",
              id: "nonce_patterns",
              meta: "Score 14\u201394 \u00b7 Wt 0.15\u20132.40",
              summary: "Tests whether 32-bit block header nonces share a hardware or custom-software distribution bias, especially the early Patoshi restricted LSB band.",
              howItWorks: "For blocks below #50,000, measures each wallet's hit rate inside Patoshi LSB [0..9] U [19..58] (50/256 = 19.53% uniform chance), OrganOfCorti sub-bands (B0..B4 plus forbidden GAP 10..18), and era-calibrated Bayesian Patoshi likelihood ratios (~5.09x per in-band block vs ~0.006x per [10..18] gap hit). When both hit >= 85%, runs an exact binomial tail test: p < 0.001 scores 94.0 (wt 2.4), p < 0.01 scores 88.0 (wt 2.0), else 82.0 (wt 1.7); Patoshi vs non-Patoshi mismatch scores 14.0 (wt 1.7). With >= 4 blocks records invariant fixed-zero/fixed-one nonce bitmasks; with >= 5 blocks runs 1-sample and 2-sample Kolmogorov-Smirnov tests on 32-bit nonces, LSBs, and MSBs (divergent p < 0.02 scores 18.0; matching non-uniform bias scores 78.0).",
              accuracy: "Very high precision on multi-block pre-50k sets (random coincidence drops as (50/256)^n: 3.82% for 2 blocks, <0.03% for 5 blocks) and a reliable separator between Patoshi and non-Patoshi early miners.",
              drawbacks: "Single-block pairs carry a 3.82% random coincidence rate; modern SHA-256 ASICs sweep nonces uniformly (neutral 50.0, wt 0.25); skipped (N/A) if either target mined 0 blocks."
            },
            {
              title: "2. Nonce Nibbles (Z & P Anomalies)",
              id: "nonce_nibbles",
              meta: "Score 20\u201382 \u00b7 Wt 0.15\u20131.40",
              summary: "Inspects all 8 little-endian hexadecimal nibbles of the 32-bit nonce for Oskarsdottir & Mallett (2021) Z-Anomaly and P-Anomaly hardware artifacts.",
              howItWorks: "Extracts little-endian nibbles nibbles_le[0..7] and tests Z-Anomaly (penultimate nibble == 0, baseline 6.25%) and P-Anomaly (first nibble in 0..3, baseline 25%) via exact binomial tail p-values. Requires >= 4 blocks per wallet. Both Z-high (>= 30%, p < 0.02) scores 82.0 (wt 1.4) vs mismatch 20.0 (wt 1.2); both P-high (>= 65%, p < 0.03) scores 78.0 (wt 0.85) vs mismatch 22.0.",
              accuracy: "Moderate-to-high statistical specificity on multi-block early datasets; P-Anomaly weight is intentionally capped at 0.85 to limit overlap with nonce_patterns.",
              drawbacks: "Remains neutral (50.0, wt 0.15) on wallets with < 4 mined blocks; partially correlated with Patoshi LSBs; non-discriminating on modern uniform ASIC nonces."
            },
            {
              title: "3. Hardware Generation & Byte-Order Scan",
              id: "hardware_generation",
              meta: "Score 16\u201382 \u00b7 Wt 0.25\u20131.35",
              summary: "Classifies 2009\u20132010 stock host-LE CPUs vs ByteReverse/getwork GPUs, reverse-scan rigs, and multi-GPU farms by nonce byte-order saturation and extraNonce turnover.",
              howItWorks: "Tests binomial saturation on MSB < 16 (host-LE CPU), LSB < 16 outside Patoshi (ByteReverse GPU), MSB >= 240 (reverse scan), and split-half MSB [0..15] U [128..143] (p < 0.01) alongside intra-wallet MH/s extraNonce turnover. Incompatible tiers score 16.0\u201322.0 (wt 1.0\u20131.35, high confidence); matching distinctive tiers score 76.0\u201382.0 (wt 1.15); Patoshi match is capped to wt 0.60.",
              accuracy: "High accuracy as a negative classifier separating incompatible hardware generations (CPU vs GPU vs modern ASIC/pool); moderate positive specificity.",
              drawbacks: "Class-level rather than unique-device attribution (many miners ran stock bitcoind or poclbm); requires >= 4 blocks for full byte-order tests; one miner upgrading CPU -> GPU incurs a mismatch penalty."
            },
            {
              title: "4. ExtraNonce Continuity",
              id: "extranonce_continuity",
              meta: "Score 16\u201396 \u00b7 Wt 0.15\u20132.60",
              summary: "Checks pre-BIP34 monotonic linear extraNonce RAM counter progression across wallets, or post-BIP34 Stratum extraNonce slot widths.",
              howItWorks: "Pre-BIP34 (< #227,836): interleaves both wallets by timestamp. Gaps > 14 days score 18.0. With >= 3 blocks, computes cross-wallet monotonicity and OLS regression R^2 and implied MH/s: slope >= 0, mono >= 80%, R^2 >= 0.85 scores 82\u201396 (wt 2.6, high); resetting/disjoint scores 16.0 (wt 2.1). With 2 blocks total, checks 0 <= delta_en <= 50, dt <= 24h, and 0.05\u2013500 MH/s (86.0 vs 18.0). Post-BIP34 compares modal Stratum slot byte lengths (mismatch 22.0; common 8B slot neutral 52.0).",
              accuracy: "Very high precision on continuous pre-BIP34 runs with >= 3 interleaved blocks; post-BIP34 primarily separates pools using differing slot widths (e.g. 6B vs 9B).",
              drawbacks: "Client restarts reset extraNonce near 1 (breaking same-machine continuity across reboots or >14d gaps); 2-block pairs can coincide by chance without RANSAC context; post-BIP34 Stratum slots cannot track individual ASICs."
            },
            {
              title: "5. Neighbor RANSAC ExtraNonce Cloud & Cohort Expansion",
              id: "neighbor_ransac_cloud",
              meta: "Score 12\u201392 \u00b7 Wt 1.05\u20132.40",
              summary: "Decomposes surrounding pre-BIP34 blocks into piecewise-linear RANSAC extraNonce tracks, and applies Track-Level Cohort Expansion (N=1 -> N=20+) with RTC crystal-drift extrapolation across machine reboots.",
              howItWorks: "Pools target and neighbor pre-BIP34 blocks and iteratively extracts up to 10 contiguous monotonic linear runs (0.05\u20132,000 MH/s, residual tolerance max(5, min(35, 0.04*delta_en)), breaking on reboot drops or > 3d gaps, requiring >= 4 inliers and OLS R^2 >= 0.85). Both wallets on the same track score 92.0 (inliers >= 6, R^2 >= 0.95) or 88.0 (wt 2.4, high); separate concurrent overlapping tracks score 14.0 (wt 2.0, high). When targets sit on non-overlapping tracks separated by a reboot (<= 365d), compare_track_cohorts expands both single-block wallets into their full sibling cohorts and compares implied physical MH/s hashrate, hardware nonce regime & 2-sample KS distributions, cohort clock skew, circadian phase, and robust Theil-Sen unsynced RTC crystal-drift extrapolation (ppm/day, <= 90d, outlier-only) \u2014 scoring 12.0\u201384.0.",
              accuracy: "One of MinerDNA's strongest pre-BIP34 links\u2014capable of linking 1-block 0-tx wallets onto a shared 10+-block CPU slope OR bridging them across reboots via expanded cohort telemetry while cleanly contradicting mismatched Patoshi/CPU/GPU cohorts.",
              drawbacks: "Strictly pre-BIP34 (< #227,836); skipped unless neighbor window or Era Index is enabled; one human operating two separate CPUs simultaneously appears on separate tracks (14.0); cohort expansion across > 365 days is capped at low confidence."
            },
            {
              title: "6. Clock Skew, Two-Sided Bracket Outliers & Mining Era",
              id: "clock_skew_and_era",
              meta: "Score 8\u201378 \u00b7 Wt 0.20\u20131.70",
              summary: "Measures multi-year era gaps, computes two-sided neighbor-bracket clock residuals (h-1/h+1 or h-5..h+5) to detect misconfigured unsynced PC clocks, and compares header timestamps against Median Time Past.",
              howItWorks: "Gaps > 5 years score 8.0 (wt 1.7, high) and trigger scorer.py's <= 35.0 global era cap unless strong on-chain proof exists; 1\u20135 year gaps score 25.0. Within <= 1 year, computes symmetric two-sided residuals r(h) = t(h) - t_neighbors(h) (canceling the ~55-minute one-sided MTP lag) and flags fast-clock spikes (r >= +600s with t[h+1] < t[h]) and slow-clock dips (r <= -600s with t[h] < t[h-1]). Normal NTP-synced PCs (|r| < 360s) stay strictly neutral in the dead-zone; matching extreme outlier offsets in the same direction score 78.0 (both reversal-confirmed, wt 1.45) or 72.0 (wt 1.15); an outlier PC vs a synced/opposite clock within 90 days excludes at 16.0 (wt 1.6, high). Falls back to Mann-Whitney U on timestamp - mediantime (>= 4 blocks each).",
              accuracy: "Highly reliable cross-era impossibility filter and strong single-block outlier separator; strict +-360s dead-zone ensures normal NTP-synced PCs and modern ASIC nTime rolling never falsely cluster.",
              drawbacks: "Most post-2012 miners run NTP-synced clocks (~0s residual -> neutral); single-block Poisson variance prevents measuring sub-minute quartz crystal drift without multi-block RANSAC tracks or external P2P first-seen logs."
            },
            {
              title: "7. Block Time Differences",
              id: "block_time_differences",
              meta: "Score 8\u201380 \u00b7 Wt 0.20\u20131.60",
              summary: "Tests cross-wallet height-ordered timestamp inversions (Lerner single-clock rule), consecutive 0\u201360s zero-propagation bursts, Patoshi >= 300s pacing, and UTC schedules.",
              howItWorks: "Skipped if era gap > 5 years. Checks: (1) cross-wallet timestamp inversions within <= 10 blocks (h2 > h1 yet t2 < t1 -> score 8\u201320, wt 1.6); (2) adjacent blocks (|dh| == 1) with 0 <= dt <= 60s excluding Patoshi-vs-Patoshi (score 80.0, wt 1.3); (3) Patoshi >= 300s inter-block floor on #500..#54,316 (both >= 85% -> 74.0; mismatch -> 24.0); (4) >= 4-block UTC hour cosine fallback.",
              accuracy: "Strong negative signal when nearby cross-wallet timestamp inversions occur; helpful positive corroboration for consecutive zero-propagation bursts and multi-block 300s adherence.",
              drawbacks: "Multi-server pools and ASIC nTime rolling can cause benign inversions; independent adjacent blocks still have a ~9.5% Poisson chance of landing <= 60s apart; a single random block passes >= 300s ~60.7% of the time."
            }
          ]
        },
        {
          title: "Mining Software & Block Template Checks (4 Checks)",
          items: [
            {
              title: "8. Version Rolling (nVersion / BIP320)",
              id: "version_rolling",
              meta: "Score 12\u201385 \u00b7 Wt 0.30\u20131.80",
              summary: "Compares block header nVersion regimes (legacy pre-BIP9 vs BIP9/AsicBoost), rare non-BIP320 firmware rolling bits, and disjoint multi-block BIP320 bitmasks.",
              howItWorks: "Decomposes version >= 0x20000000 into BIP320 bits (0x1FFFE000) and non-BIP320 bits, OR'd across sampled blocks. Legacy vs BIP9 mismatch scores 12.0 (wt 1.5, high); matching non-BIP320 bits score 85.0 (wt 1.8) vs mismatch 18.0; rolling vs static BIP9 scores 22.0; strictly disjoint BIP320 rolling masks across >= 4 blocks each exclude at 26.0 (wt 1.1, medium); universal defaults remain low weight (55\u201356, wt 0.30\u20130.35).",
              accuracy: "High reliability for era/regime separation and firmware mask exclusions; deliberately down-weighted on standard defaults.",
              drawbacks: "BIP9 soft-fork activation bits (bits 0..12) sit outside 0x1FFFE000 and can create shared non-BIP320 bit matches across unrelated pools during soft-fork signaling; bitwise-OR masks vary with sample size."
            },
            {
              title: "9. Coinbase Structure, AuxPoW Geometry & Witness Markers",
              id: "coinbase_structure",
              meta: "Score 8\u201388 \u00b7 Wt 0.75\u20132.10",
              summary: "Parses coinbase scriptSig ASCII tags, 33 known pool signatures, full AuxPoW tree geometry (merkle_size & merkle_nonce), non-minimal OP_PUSHDATA encoding, extraNonce offsets, and BIP141 witness reserved values.",
              howItWorks: "First checks rare non-zero BIP141 SegWit coinbase witness reserved values (identical custom marker -> 84.0, wt 1.9, high; distinct non-zero -> 16.0; custom vs all-zero -> 20.0). Two distinct known pools score 8.0 (wt 2.1, high); tagged pool vs untagged solo scores 14.0 (wt 1.7). Same public pool is capped at 66.0 (wt 1.2) or 52.0 with distinct worker tags. Matching custom non-pool solo tags score 88.0 (wt 2.0, high). For untagged blocks, compares AuxPoW (merkle_size, merkle_nonce) geometry (custom match 82.0 vs mismatch 16.0), non-minimal OP_PUSHDATA push quirks (mismatch 34.0), and tx version/sequence defaults (64.0, wt 0.75).",
              accuracy: "High precision for separating rival pools, custom AuxPoW/witness stacks, and solo tags; capped on public pools so shared pool infrastructure is not mistaken for one unique ASIC.",
              drawbacks: "Coinbase ASCII tags are unauthenticated arbitrary bytes (spoofable); one farm splitting hashpower across two pools gets penalized at 8.0; all untagged 2009 stock bitcoind blocks share identical defaults."
            },
            {
              title: "10. Coinbase Outputs, Unspent P2PK Keys & Output Ordering",
              id: "coinbase_outputs",
              meta: "Score 12\u201398 \u00b7 Wt 0.20\u20133.00",
              summary: "Inspects unspent P2PK public key reuse & compression format (zero-spend!), coinbase output slot ordering, merged-mining OP_RETURN protocols, and payout script formats.",
              howItWorks: "Directly inspects unspent P2PK coinbase scriptPubKeys without requiring any outgoing spend: identical raw P2PK public key across two targets scores 98.0 (wt 3.0, high cryptographic match); 65B uncompressed (04...) vs 33B compressed (02/03...) mismatch scores 22.0 (wt 1.4, high). Strips universal SegWit witness_commitment (aa21a9ed) and scores non-SegWit merged-mining OP_RETURN Jaccard (exact 82.0, partial 48.0, disjoint 12.0). Divergent multi-output slot ordering (e.g. payout>witness vs witness>payout) scores 24.0 (wt 1.1); disjoint payout script types score 20.0.",
              accuracy: "Cryptographic-grade zero-spend match on reused unspent P2PK coinbase keys and strong infrastructure separator across merged-mining and output-ordering templates.",
              drawbacks: "Most standard early miners generated fresh P2PK keys per block (so exact P2PK reuse only catches custom hardcoded-key rigs); upgrading payout scripts over time incurs a divergence penalty."
            },
            {
              title: "11. Intra-Block Transaction Policy & Template Ordering",
              id: "block_policy",
              meta: "Score 16\u201384 \u00b7 Wt 0.20\u20131.50",
              summary: "Fingerprints how the miner's node selected and ordered other users' transactions inside the mined block (works even for 1-block 0-tx wallets), plus soft-cap tiers, zero-fee policy, and fee-forfeiture quirks.",
              howItWorks: "Era gaps > 1 year score 35.0 (wt 0.20). For non-empty target blocks (tx_count >= 2, <= 5 mined blocks per target), samples page 0 of block transactions (/block/{hash}/txs) to classify Spearman fee-rate ordering (feerate_desc, legacy 0.3.20\u20130.12 priority_mixed, or non_feerate_or_permuted), historical soft-cap tiers (cap_50kb, cap_250kb, cap_500kb, cap_750kb, cap_1mb, segwit_full), zero-fee inclusion, and coinbase fee-claim discipline. Matching rare fee-forfeiture/underpaid-subsidy quirks scores 82.0 (wt 1.5) vs mismatch 22.0 (wt 1.3); matching rare ordering/soft-cap policies scores up to 84.0 (wt 1.35) vs divergent policies down to 16.0. Falls back to empty-block rate and weight utilization (62.0 / 28.0, low) on empty blocks.",
              accuracy: "Unlocks rich software/node-template evidence on single-block zero-transaction wallets whenever the mined block contains >= 4 non-coinbase transactions.",
              drawbacks: "Empty 1-tx blocks (most 2009 Satoshi-era blocks) lack intra-block transactions and fall back to low-weight fullness comparison; modern blocks overwhelmingly share standard Bitcoin Core feerate_desc sorting."
            }
          ]
        },
        {
          title: "On-Chain Graph & Behavioral Checks (7 Checks)",
          items: [
            {
              title: "12. Direct & 1-Hop On-Chain Graph",
              id: "onchain_graph",
              meta: "Score 20\u201398 \u00b7 Wt 0.50\u20133.00 \u00b7 Strong On-Chain",
              summary: "Detects Common-Input-Ownership (CIOH) co-spends, direct transfers, shared consolidation sweeps, and shared non-dust funders while neutralizing CoinJoins and tribute dust.",
              howItWorks: "Pre-filters CoinJoins (>= 10 input addrs and >= 3 equal outputs) and unsolicited tribute dust (< 50,000 sats, or < 100,000 sats in >= 10-output batches). Priority tiers: block payout match 98.0 (wt 2.5); CIOH co-spend 95.0 (wt 3.0, high); direct + shared sweep 88.0 (wt 2.5); shared sweeps 82.0 (wt 2.2); direct transfer 76.0 (wt 1.8); shared non-dust funder 65.0 (wt 1.2); CoinJoin-only 20.0 (wt 0.5). Missing links return N/A (zero penalty).",
              accuracy: "Highest empirical precision in Bitcoin forensics for non-CoinJoin CIOH (~95\u201399%+); dust filtering eliminated 370+ spam edges with zero false merges in live 2009\u20132012 benchmarks.",
              drawbacks: "2-party PayJoin or small (<10 input) CoinJoins evade the CoinJoin heuristic; reused exchange/merchant deposit addresses mimic shared sweeps; direct transfers can be buyer-seller payments; bounded by max_txs fetch window."
            },
            {
              title: "13. Multi-Hop Peel Chain & Bidirectional BFS",
              id: "peel_chain_2hop",
              meta: "Score 35\u201388 \u00b7 Wt 0.45\u20132.40 \u00b7 Strong >= 75",
              summary: "Traces 2 to 4 hops forward (guarded change/sweeps) and backward (funding ancestors) using Kappos et al. (2022) findNext2 purity and a dust-aware exchange-hub shield.",
              howItWorks: "Selects top 5 highest-value (>= 50k sat) single-output sweeps or consensus-voted change outputs (self-reuse or >= 2 unanimous votes with 0 conflicts across optimal change, power-of-ten rounding, Satoshi-safe script match exempting P2PK, and fresh address). Blocks hubs (> 10 real non-dust txs or > 200 raw txs, rescuing dusted wallets with <= 10 non-dust txs). Scores: 2-hop findNext2 CIOH 88.0 (wt 2.4, high); shared <= 20-tx Hop-2 sinks 80\u201382; bidirectional 2\u20134 hop path 78\u201382; forward convergence 80.0; backward ancestor 68.0 (wt 1.3, low).",
              accuracy: "Very high precision for 2-hop findNext2 CIOH (0.02% literature FDR reinforced by hub blocking and abstention); precision tapers over 3\u20134 hops and backward ancestors.",
              drawbacks: "Opt-in (--trace-hops 2..4 / Deep Analysis); conservative > 10-tx hub cap can block busy personal consolidation wallets (false negatives); single-output payments to OTC desks can resemble sweeps; batched (> 2 output) txs abstain."
            },
            {
              title: "14. ECDSA DER Signatures",
              id: "ecdsa_signatures",
              meta: "Score 20\u201396 \u00b7 Wt 0.35\u20132.80 \u00b7 Strong >= 90",
              summary: "Parses outgoing scriptSig DER (r, s) signatures to catch cryptographic nonce r-value collisions and compare legacy OpenSSL High-S vs modern Low-R grinding libraries.",
              howItWorks: "Checks exact intersection of normalized 256-bit r values across wallets: any shared r collision scores 96.0 (wt 2.8, high, Strong On-Chain). Otherwise profiles each signer as legacy_openssl_high_s (s > N/2), modern_low_r_grinder (>= 3 sigs, 0 High-R), or standard_low_s_non_grinding: incompatible profiles score 20.0 (wt 1.15); both legacy High-S score 72.0 (wt 0.90, supporting only); generic compatible Low-S scores 56.0 (wt 0.35).",
              accuracy: "Near-certain cryptographic link on genuine r-value collisions (~2^-128 random chance); strong negative separator between legacy OpenSSL and modern Low-R custody wallets.",
              drawbacks: "Inspects scriptSig only (returns N/A on native SegWit bc1q... witness stacks and Taproot Schnorr); 3-signature non-grinding wallets have a 12.5% chance of looking Low-R; upgrading wallet apps across years causes mismatch; shared buggy RNGs (e.g. 2013 Android bug) can link unrelated victims."
            },
            {
              title: "15. Synchronized Dormant Awakening",
              id: "dormant_awakening",
              meta: "Score 25\u201390 \u00b7 Wt 0.35\u20132.20 \u00b7 Strong >= 75",
              summary: "Detects wallets that each stayed untouched for >= 1 year and then broadcast their very first spends within the same block window, even with zero shared addresses.",
              howItWorks: "Measures dormancy from earliest confirmed non-dust receipt (>= 50k sats or coinbase) to earliest confirmed outgoing spend. Requires >= 365 days dormancy on both wallets. Waking within <= 6 blocks (~1h) scores 90.0 (wt 2.2, high); <= 144 blocks (~24h) scores 84.0 with shared destination script types or 80.0 (wt 1.8); <= 1,008 blocks (~1w, >= 2y dormant) scores 68.0; > 52,560 blocks (> 1y apart) scores 25.0.",
              accuracy: "Very high precision for multi-year cold vaults awakening within <= 6 blocks (linked both the Dec 2009 17-year siblings at 0 blocks apart and the 2011 80k BTC Whale pair at 5 blocks apart).",
              drawbacks: "Extreme price spikes, hack panics, or fork events can wake unrelated dormant holders on the same day/week; staggered whale sales across years score 25.0; requires both wallets to have spent after >= 1y dormancy."
            },
            {
              title: "16. Cross-Chain Fork & Airdrop Key Reuse (BCH / BSV / XEC / CLAM / BTG)",
              id: "crosschain_fork_reuse",
              meta: "Score 78\u201396 \u00b7 Wt 1.80\u20133.00 \u00b7 Strong >= 75",
              summary: "Queries post-fork Bitcoin Cash (#478,558+), Bitcoin SV (#556,766+), live eCash/XEC (#661,648+ via Chronik protobuf), and optional May 2014 CLAM airdrop & Bitcoin Gold (BTG) ledgers to unmask shared private-key sweeps even if BTC never moved.",
              howItWorks: "Applies to pre-fork legacy 1.../3... addresses when enabled. Queries Haskoin BCH (CashAddr normalized), WhatsOnChain BSV, and live Chronik eCash/XEC (pure-stdlib protobuf decoder), while deterministically deriving May 2014 CLAM (0x89 x...) and BTG (0x26/0x17) companion addresses and supporting optional CLAM/BTG/AuxPoW endpoints via env config. Filters < 50k sat dust. Shared post-fork/airdrop co-spend txid scores 96.0 (wt 3.0, high); shared co-inputs score 92.0 (wt 2.8); shared sweep sinks score 86.0 (wt 2.4); direct transfer scores 78.0 (wt 1.8).",
              accuracy: "Cryptographic-grade key-control proof on shared post-fork or CLAM airdrop co-spends because all five UTXO chains require the exact same secp256k1 private keys as BTC.",
              drawbacks: "Pre-August 2017 legacy addresses only (skips bc1...); sweeping fork coins to shared exchange deposit/splitter addresses can mimic shared sweeps; CLAM/BTG live queries require optional custom API endpoints or keys; silent if fork/airdrop coins were never claimed."
            },
            {
              title: "17. Circadian Sleep & Activity Rhythm",
              id: "circadian_sleep",
              meta: "Score 26\u201372 \u00b7 Wt 0.20\u20130.80 \u00b7 Supporting",
              summary: "Applies midnight-wrapping circular statistics (Rayleigh uniformity, 6h/8h sleep-window scan, and Mardia-Watson-Wheeler two-sample test) across spend or block timestamps.",
              howItWorks: "Prefers >= 6 confirmed outgoing spends per wallet (fallback: >= 8 mined blocks). Computes circular mean UTC hour, finite-sample Rayleigh p-value (Berens 2009 / Zar 1999), 24-hour wrapping 6h quiet-window scan (plus Karaivanov 05:00\u201311:00 UTC benchmark), and MWW test (chi-squared or 1,000 permutations). Antipodal schedules (p_mww < 0.02, phase delta >= 6.5h, Jaccard <= 0.25) score 26.0 (wt 0.80); aligned periodic schedules score 72.0 (wt 0.80); uniform 24/7 mined rigs score neutral 52.0 (wt 0.20).",
              accuracy: "Statistically sound circular test useful for ruling out antipodal timezones or separating 24/7 bots from manual human spenders; low standalone positive uniqueness.",
              drawbacks: "Entire continents share identical 6-hour sleep windows; confirmation timestamps lag broadcast times during mempool congestion; automated bots, travel, or global teams erase single-timezone rhythms; skipped below event minimums."
            },
            {
              title: "18. Outgoing Transaction Software Behavior",
              id: "tx_behavior",
              meta: "Score 18\u201375 \u00b7 Wt 0.65 \u00b7 Supporting",
              summary: "Averages up to 7 wallet construction habits (tx version, RBF, anti-fee-sniping locktime, BIP69 sorting, pubkey compression, zero-fee rate, guarded change bias).",
              howItWorks: "Requires >= 2 outgoing non-coinbase txs per wallet. Evaluates version overlap, RBF sequence (< 0xFFFFFFFE), locktime within 100 blocks of height, BIP69 canonical ordering, 65B uncompressed vs 33B compressed scriptSig pubkeys, historic zero-fee rate, and guarded change position bias (>= 5 detections). Fixed wt 0.65, low confidence. Excludes UTC hours to avoid double-counting circadian_sleep.",
              accuracy: "Supporting client-family fingerprint only; capped by scorer.py so matching software defaults can never cluster wallets on their own.",
              drawbacks: "Millions of independent Bitcoin Core or Electrum users share identical defaults (~70\u201375); upgrading wallets across years creates divergence; BIP69 matches 50% by chance on single 1-in/2-out txs; scriptSig pubkey check omits SegWit witnesses."
            }
          ]
        },
        {
          title: "Composite Scoring, Guardrails & Infrastructure",
          items: [
            {
              title: "Decomposed Two-Track Score Blending & Verdict Bands",
              id: "scorer.py",
              meta: "55/45 Blend \u00b7 5 Verdicts",
              summary: "Explains how MinerDNA combines miner_score (checks 1\u201311) and onchain_score (checks 12\u201318) without letting weak habits overpower physical evidence.",
              howItWorks: "Strong On-Chain signals are onchain_graph (any score), peel_chain_2hop >= 75, dormant_awakening >= 75, crosschain_fork_reuse >= 75, and ecdsa_signatures >= 90. When both miner_score and Strong On-Chain exist, overall = 0.55*miner + 0.45*onchain (floor 82.0 if max_strong >= 90). Miner + supporting habits only adjusts miner_score by at most +-5.0 pts. Supporting habits alone are hard-capped at 55.0. Verdicts: >= 80 Strongly Linked, >= 65 Probably Linked, >= 45 Weakly Linked, >= 25 Unlikely, < 25 Independent.",
              accuracy: "Achieved 10/10 accuracy on ground-truth pairs and exact 7/7 entity cluster recovery (0 false merges, 0 missed clusters) across 45 pairs in the 2009\u20132012 live mainnet benchmark.",
              drawbacks: "Transitive single-linkage clustering (connected components >= 65.0) means a single borderline false-positive edge can bridge two clusters if threshold is lowered aggressively."
            },
            {
              title: "False-Positive Shields (Dust, CoinJoin, Hubs, Era-Gap & Single-Block Ceiling)",
              id: "guardrails",
              meta: "5 Automated Defenses",
              summary: "Built-in defenses against adversarial dusting attacks, collaborative mixes, exchange deposit hubs, cross-era coincidences, and single-block Shannon information limits.",
              howItWorks: "(1) Tribute Dust Shield drops incoming receipts < 50k sats (or < 100k in >= 10-output batches); (2) CoinJoin Shield excludes >= 10-input / >= 3-equal-output mixes from CIOH; (3) Dust-Aware Hub Guard blocks > 10 non-dust tx hubs while rescuing dusted personal wallets (<= 200 raw, <= 10 non-dust); (4) Era-Gap Guard hard-caps overall <= 35.0 if mined blocks are > 5 years apart without strong on-chain proof >= 75; (5) Single-Block Information Ceiling caps uncorroborated 1-block / 0-outgoing-tx pairs at <= 62.0 (low confidence, below the 65.0 cluster threshold) unless backed by a breakthrough signal (RANSAC track/cohort >= 72, Patoshi >= 80, fork/airdrop spend, custom coinbase/P2PK/AuxPoW/witness marker >= 80, outlier two-sided PC clock >= 76, or distinctive intra-block template >= 74).",
              accuracy: "Neutralized 370+ unsolicited spam transactions, blocked Kraken exchange consolidation hubs in live mainnet testing, and guarantees unrelated unspent single-block wallets never falsely merge on generic v1 defaults.",
              drawbacks: "Precision-first thresholds intentionally trade some recall (e.g. active personal wallets > 10 real txs are blocked during multi-hop tracing, and uncorroborated single-block pairs stay below cluster threshold rather than risking false merges)."
            },
            {
              title: "Automated Verification & Test Suite (77 Tests)",
              id: "pytest_suite",
              meta: "77 Passed \u00b7 75 Offline + 2 Live",
              summary: "Comprehensive pytest verification covering all 18 analyzers, single-block/zero-tx breakthroughs, two-sided RTC clock drift, web UI, /docs proxy, and live mainnet calibration.",
              howItWorks: "Runs 77 automated tests across 13 test modules: 75 fast offline tests (unit & branch coverage across all 18 analyzers, Patoshi attribution, Dust/CoinJoin/Hub shields, 4-hop bidirectional BFS, EraIndex SQLite round-trips, Arkham provenance, 7 single-block/zero-tx & crystal-clock drift tests, XEC protobuf & CLAM/BTG fork checks, PDF/HTML/JSON reports, web server APIs & /docs proxy) plus 2 live Bitcoin mainnet calibration smoke tests (Satoshi vs Hal Finney vs modern pools, and 2010 CPU vs GPU calibration).",
              accuracy: "All 77/77 tests execute cleanly via pytest with zero regressions across every scoring invariant, guardrail, and frontend API endpoint.",
              drawbacks: "Unit and synthetic scenario tests validate mathematical invariants and parser correctness; real-world attribution still requires historical context and human verification."
            }
          ]
        }
      ]
    },
    inspect: {
      modeKey: "inspect",
      name: "Inspect",
      route: "/inspect",
      guideRoute: "/guide/inspect",
      docsRoute: "/docs/services/inspect-mode",
      eyebrow: "MODE 02 \u00b7 SINGLE-TARGET AUDIT",
      brief:
        "Use Inspect Mode to determine whether a single Bitcoin wallet or mined block matches Satoshi Nakamoto's Patoshi miner fingerprint. Evaluate one address or block height against 7 attribution criteria, header signatures, and sampled mined-block telemetry.",
      serviceSummary:
        "Inspect Mode audits a single Bitcoin wallet address or coinbase block height against 7 published Patoshi / Satoshi attribution criteria, low-level header nonce bands, pre-BIP34 extraNonce neighbor slopes, and coinbase spend discipline. Use it to evaluate whether an early address or block exhibits Satoshi Nakamoto's custom miner fingerprint and export a complete single-target dossier.",
      highlights: [
        "Evaluates the Patoshi LSB band, OrganOfCorti sub-bands, and nonce nibble anomalies.",
        "Checks pre-BIP34 extraNonce monotonicity, +-50 neighbor RANSAC tracks, and spend status.",
        "Exports single-target PDF and JSON attribution dossiers with optional Arkham verification."
      ],
      lead:
        "Inspect Mode runs Layer 0 Satoshi/Patoshi attribution (patoshi.py) alongside coinbase telemetry, hardware endianness profiling, and optional +-50 block RANSAC neighbor context for any single address or mined block height.",
      kpis: [
        { val: "7 Criteria", lbl: "Structured PASS / FAIL / INFO attribution checks" },
        { val: "#0 .. #54,316", lbl: "Active Patoshi window (BitMEX core <= #20,000)" },
        { val: "19.53%", lbl: "Exact uniform chance of Patoshi LSB hit (50/256)" },
        { val: "+-50 Blocks", lbl: "Deep neighbor cloud for single-block RANSAC" }
      ],
      sections: [
        {
          title: "1. Seven Patoshi / Satoshi Attribution Criteria",
          intro: "Every check outputs PASS, FAIL, or INFO evidence backed by published Bitcoin archaeology.",
          bullets: [
            [{ code: "Patoshi LSB Band" }, { text: ": evaluates exact binomial probability over " }, { code: "[0..9] U [19..58]" }, { text: " (50/256) and forbidden gap " }, { code: "[10..18]" }, { text: "." }],
            [{ code: "Timestamp Discipline" }, { text: ": verifies Lerner's zero timestamp inversions and " }, { code: ">= 300s" }, { text: " post-bootstrap floor (" }, { code: "#500..#54,316" }, { text: ")." }],
            [{ code: "Spend & Template Audit" }, { text: ": tracks Whale Alert coinbase dormancy status and clean legacy " }, { code: "v1 / P2PK" }, { text: " coinbase structure." }]
          ]
        },
        {
          title: "2. Neighbor RANSAC Context & Telemetry",
          intro: "Places even a single 2009 block into its surrounding extraNonce trajectory.",
          bullets: [
            [{ text: "Enabling " }, { code: "Deep Inspection" }, { text: " scans " }, { code: "+-50" }, { text: " surrounding blocks (or local Era Index SQLite) to recover continuous RANSAC slopes." }],
            [{ text: "Displays per-block tables (" }, { code: "Height" }, { text: ", " }, { code: "Nonce Hex" }, { text: ", " }, { code: "LSB Sub-band" }, { text: ", " }, { code: "ExtraNonce" }, { text: ", " }, { code: "Payout" }, { text: ") plus optional Arkham OSINT provenance." }]
          ]
        }
      ],
      deepHeading: "Technical Deep Dive: The 7 Patoshi Attribution Checks & Classification Rules",
      deepSub: "Expand each dropdown to review exact scoring weights, hard guards, literature references, and limitations.",
      deepGroups: [
        {
          title: "Patoshi / Satoshi Attribution Checks (7 Checks)",
          items: [
            {
              title: "1. Mined Blocks Presence",
              id: "mined_blocks_present",
              meta: "Gate Check \u00b7 Layer 0",
              summary: "Verifies whether the inspected address directly received coinbase block rewards.",
              howItWorks: "Inspects fetched transactions for coinbase inputs paying the target address (or resolves a direct block:<height> token). If 0 mined blocks exist, returns No Direct Mined Blocks (satoshi_score = N/A) and flags whether earliest transaction height <= #100,000 indicates a Satoshi-era recipient.",
              accuracy: "Exact on complete transaction histories; guarantees non-mining recipient wallets are never falsely given a Patoshi header score.",
              drawbacks: "On heavily active addresses exceeding max_txs, earliest coinbase transactions may sit outside a newest-first Esplora page unless legacy oldest-first paging or Electrum is used."
            },
            {
              title: "2. Patoshi Active Height Window",
              id: "patoshi_height_window",
              meta: "Score 15\u201392 \u00b7 Wt 1.1\u20131.5",
              summary: "Checks whether mined heights fall inside Satoshi's documented active mining window (#0..#54,316) and applies BitMEX Research #20,000 sensitivity caveats.",
              howItWorks: "All blocks > #54,316 immediately classify as Post-Satoshi Era (0.0, high confidence). Mixed pre/post #54,316 fails at 15.0 (wt 1.5). Inside window: max <= #20,000 scores 92.0 (wt 1.3); <= #36,288 scores 84.0 (wt 1.2 + BitMEX caveat); #36,289..#54,316 scores 72.0 (wt 1.1 + elevated noise warning).",
              accuracy: "Definitive exclusion for any wallet mining after May 2010 (#54,316); transparently grades late-2009 uncertainty.",
              drawbacks: "Height alone cannot distinguish Satoshi from Hal Finney, Martti Malmi, or dozens of other 2009\u20132010 hobbyists."
            },
            {
              title: "3. Patoshi Restricted Nonce LSB Band",
              id: "patoshi_nonce_lsb",
              meta: "Score 5\u201394 \u00b7 Wt 2.5\u20133.0 \u00b7 Hard Guard",
              summary: "Primary hardware/software discriminator checking nonce LSB membership in [0..9] U [19..58] and forbidden gap [10..18].",
              howItWorks: "100% hit rate scores 94.0 (>= 3 blocks) or 86.0 (1\u20132 blocks, wt 2.8); >= 80% scores 76.0 (wt 2.5) and warns on any hit in forbidden gap [10..18]; < 80% fails at 5.0 (if 0%) or 25*rate (wt 3.0). Hard guard: 0% LSB caps final satoshi_score <= 28.0; < 50% caps final satoshi_score <= 48.0.",
              accuracy: "Strongest single indicator in Layer 0; a 0% LSB rate rules out Patoshi with high confidence regardless of era or P2PK format.",
              drawbacks: "A single non-Patoshi block still has a 50/256 (19.53%) chance of hitting the band by luck, so 1-block targets always emit a sample-size caveat."
            },
            {
              title: "4. Zero Timestamp Inversions",
              id: "zero_timestamp_inversions",
              meta: "Score 10\u201384 \u00b7 Wt 1.4\u20131.8",
              summary: "Tests Lerner's (2020) single-PC clock invariant: Patoshi blocks never display negative timestamp deltas against parent or prior blocks.",
              howItWorks: "Counts parent inversions (timestamp < prev_block_timestamp) plus internal height-ordered inversions among the target's early blocks. Zero inversions pass at 84.0 (wt 1.4); any inversion fails at 10.0 (wt 1.8).",
              accuracy: "Useful negative separator against out-of-sync multi-machine or drifted hobbyist clocks.",
              drawbacks: "Most independent 2009 single-PC miners also had 0 inversions (~97\u201398% of blocks are non-inverted), so passing is necessary rather than sufficient."
            },
            {
              title: "5. Patoshi >= 300-Second Minimum Delta",
              id: "patoshi_300s_gap_rule",
              meta: "Score 18\u201388 \u00b7 Wt 1.1\u20131.5",
              summary: "Checks Lerner's (2020) observation that post-bootstrap Patoshi blocks (#500..#54,316) maintain at least a 300-second delta from the previous block.",
              howItWorks: "Blocks < #500 are exempt (INFO). For heights #500..#54,316: 100% >= 300s passes at 88.0 (wt 1.4); >= 75% passes at 65.0 (wt 1.1); < 75% fails at 18.0 (wt 1.5).",
              accuracy: "Effectively caught non-Patoshi Block #30,178 (delta = 121s despite LSB = 53) in live testing.",
              drawbacks: "Any single random Poisson block has ~60.7% chance of delta >= 300s, so single-block passes require corroboration."
            },
            {
              title: "6. Coinbase Dormancy & Spend Status",
              id: "coinbase_spend_status",
              meta: "Score 10\u201388 \u00b7 Modifier -25 to 0",
              summary: "Applies Whale Alert (2020) spend-history findings separating untouched Patoshi reserves and Jan 2009 test sends from later movements.",
              howItWorks: "Unspent passes at 88.0 (wt 1.2); spent only at height <= #1,000 (early_2009_test_spend, e.g. Block 9 -> Hal Finney) passes at 80.0 (wt 1.1); spent_2009_2010 fails at 35.0 (-10 pt modifier); spent_post_satoshi (> #54,316) fails at 10.0 (-25 pt modifier). Direct block:<height> targets return INFO.",
              accuracy: "Crucial real-world filter preventing post-2010 moving 2009 blocks from being misclassified as Satoshi's dormant reserve.",
              drawbacks: "Encodes historical empirical prior (that Satoshi never moved post-2010 coins) rather than a mathematical impossibility; if Satoshi ever moved a coinbase, this modifier would penalize it."
            },
            {
              title: "7. Legacy Coinbase Template",
              id: "legacy_coinbase_template",
              meta: "Score 25\u201382 \u00b7 Wt 0.8\u20131.0",
              summary: "Verifies clean v1 block headers, raw P2PK reward script, and untagged pre-BIP34 coinbase formatting.",
              howItWorks: "Checks version == 1, p2pk payout output, and zero pool tags across early blocks: pass 82.0 (wt 0.8), fail 25.0 (wt 1.0).",
              accuracy: "Quick sanity filter against non-standard clients or early pool blocks.",
              drawbacks: "Shared by virtually all unmodified 2009\u20132010 stock bitcoind miners, hence given the lowest weight (0.8)."
            }
          ]
        },
        {
          title: "Classification Bands & Context Integration",
          items: [
            {
              title: "Final Classification Thresholds & Confidence",
              id: "assess_satoshi_attribution",
              meta: ">= 72 Likely \u00b7 52\u201371 Possible",
              summary: "How the 7 weighted checks and modifiers roll up into a classification and confidence rating.",
              howItWorks: "Weighted mean of active checks plus spend_modifier, bounded to [0, 100] and capped by the hard LSB guard (<= 28 if 0% LSB, <= 48 if < 50% LSB). Bands: >= 72.0 Likely Patoshi (Satoshi); 52.0\u201371.9 Possible Patoshi (Inconclusive / Noisy Window); < 52.0 Satoshi-Era Non-Patoshi Miner.",
              accuracy: "Cleanly separated Satoshi Blocks #9/#10 (85.4 / 86.6) from Dec 2009 Block #30,178 (35.0), Block #30,808 (20.9), Hal Finney Block #78 (15.5), and Feb 2009 Block #3,654 (47.1).",
              drawbacks: "Probabilistic attribution only; single-block wallets in #20,001..#54,316 with lucky LSB hits remain inherently ambiguous without sibling RANSAC tracks."
            }
          ]
        }
      ]
    },
    era: {
      modeKey: "era",
      name: "Era Index",
      route: "/era-index",
      guideRoute: "/guide/era-index",
      docsRoute: "/docs/services/era-index-mode",
      eyebrow: "MODE 03 \u00b7 LOCAL PRE-BIP34 ARCHIVE",
      brief:
        "Use Era Index Mode to discover sibling blocks mined by the same early CPU or rig and accelerate pre-BIP34 lookups offline. Build and query a local SQLite archive of early Bitcoin blocks (#0 .. #227,835) to recover continuous extraNonce tracks in milliseconds with zero API calls.",
      serviceSummary:
        "Era Index Mode builds and queries a local SQLite archive of immutable pre-BIP34 Bitcoin blocks (#0 through #227,835) containing header nonces, decoded numeric extraNonce counters, and derived P2PK payout addresses. Use it to discover co-mined sibling blocks lying on the same continuous CPU/rig extraNonce slope offline and accelerate Investigate and Inspect neighbor scans in milliseconds with zero remote API calls.",
      highlights: [
        "Resumable SQLite ingestion of pre-BIP34 coinbase headers, extraNonce, and P2PK payout addresses.",
        "Runs RANSAC linear slope discovery around any target height to reveal co-mined sibling blocks.",
        "Eliminates repeated public API lookups during Investigate and Inspect neighbor scans."
      ],
      lead:
        "Era Index Mode pre-archives historical coinbase metadata before BIP34 height encoding activated at block #227,836, enabling instant offline RANSAC sibling discovery and zero-API neighbor context across the entire workspace.",
      kpis: [
        { val: "#0 .. #227,835", lbl: "Immutable pre-BIP34 archival block range" },
        { val: "SQLite Local", lbl: "Thread-safe resumable era_index.sqlite store" },
        { val: "0 API Calls", lbl: "Offline neighbor lookups once heights are indexed" },
        { val: "R^2 >= 0.85", lbl: "Minimum RANSAC fit to recover sibling tracks" }
      ],
      sections: [
        {
          title: "1. Resumable Pre-BIP34 Ingestion",
          intro: "Persists block headers and decoded coinbase telemetry incrementally into local SQLite.",
          bullets: [
            [{ text: "Covers heights " }, { code: "0 .. 227,835" }, { text: " (" }, { code: "BIP34_ACTIVATION_HEIGHT = 227,836" }, { text: ") into " }, { code: "era_index.sqlite" }, { text: " or any custom path." }],
            [{ text: "Web UI indexes up to " }, { code: "500" }, { text: " blocks per batch and automatically skips already-stored heights; bulk multi-year sync runs via CLI " }, { code: "minerdna index-era" }, { text: "." }]
          ]
        },
        {
          title: "2. Offline RANSAC Sibling Discovery",
          intro: "Reconstructs continuous early CPU/rig runs around any height without touching the internet.",
          bullets: [
            [{ text: "Queries " }, { code: "+-10 .. 1,000" }, { text: " surrounding indexed blocks and fits piecewise linear RANSAC tracks over " }, { code: "(timestamp, extraNonce)" }, { text: "." }],
            [{ text: "Reveals every sibling block height, derived " }, { code: "P2PK" }, { text: " payout address, inlier count, " }, { code: "R^2" }, { text: ", and implied " }, { code: "MH/s" }, { text: " hashrate." }]
          ]
        }
      ],
      deepHeading: "Technical Deep Dive: Local SQLite Archive & Offline RANSAC Engine",
      deepSub: "Expand any dropdown below to inspect database schema, P2PK derivation, RANSAC mathematics, and operational constraints.",
      deepGroups: [
        {
          title: "Archive Schema & Extraction",
          items: [
            {
              title: "SQLite Storage Schema & Resumable Sync",
              id: "era_index.py",
              meta: "era_blocks \u00b7 Thread-Safe",
              summary: "Stores structured indexed columns alongside full serialized BlockRecord JSON for instant deserialization.",
              howItWorks: "Each row in era_blocks keys on integer height (PRIMARY KEY) and stores block_hash, version, timestamp, mediantime, prev_block_timestamp, nonce, bits, difficulty, extra_nonce_int, extra_nonce_hex, extra_nonce_len, payout_address, coinbase_tag, patoshi_lsb, and full block_record_json (preserving next_block_timestamp, block_template, AuxPoW tree geometry, and unspent P2PK pubkey metadata). Ingestion checks existing heights first so interrupted syncs resume with zero wasted requests.",
              accuracy: "Pre-BIP34 blocks (#0..#227,835) are permanently immutable deep in Bitcoin's chain, so cached rows never go stale.",
              drawbacks: "Web UI caps single-click ingestion at 500 blocks per request to avoid HTTP timeouts; archiving all 227,836 blocks is best done via CLI minerdna index-era against a local Bitcoin Core RPC or Esplora node."
            },
            {
              title: "Coinbase ExtraNonce & P2PK RIPEMD-160 Derivation",
              id: "parse_scriptsig",
              meta: "Pre-BIP34 Push Token 1",
              summary: "Extracts numeric extraNonce counters from legacy coinbase scriptSig bytes and derives standard 1... addresses from raw P2PK coinbase outputs.",
              howItWorks: "Decodes raw push tokens (including OP_1..OP_16 small integers) to extract unsigned integer extra_nonce_int from push token 1. For raw 65-byte uncompressed or 33-byte compressed P2PK coinbase outputs (common across 2009\u20132011), computes Base58Check(0x00 || RIPEMD160(SHA256(pubkey))) natively even when upstream APIs omit an address field.",
              accuracy: "Handles Satoshi-era CScriptNum/small-opcode pushes and raw P2PK outputs cleanly without external address-lookup calls.",
              drawbacks: "Custom non-standard coinbase scripts with unusual push sequences may lack a parseable integer extraNonce and are safely skipped by RANSAC."
            }
          ]
        },
        {
          title: "Discovery & Pipeline Acceleration",
          items: [
            {
              title: "Piecewise Linear RANSAC Track Recovery",
              id: "fit_ransac_extranonce_tracks",
              meta: "Inliers >= 4 \u00b7 R^2 >= 0.85",
              summary: "Separates interleaved early miners sharing a block window into discrete physical CPU/rig tracks.",
              howItWorks: "Iteratively evaluates anchor pairs within 14 days having non-negative delta_extraNonce and plausible speed 0.05\u20132,000 MH/s, gathers inliers within tolerance max(5, min(35, 0.04*delta_en)), walks contiguously forward/backward stopping at reboot resets (drop > 5) or > 3-day gaps, verifies >= 4 inliers and OLS R^2 >= 0.85, and enriches each recovered track with cohort-level nonce, hardware-regime, circadian, and Theil-Sen unsynced RTC crystal-drift (ppm) telemetry for cross-reboot Track-Level Cohort Expansion.",
              accuracy: "Recovers continuous multi-block slopes for both Patoshi and non-Patoshi 2009\u20132012 miners in milliseconds from local SQLite.",
              drawbacks: "Miners who rebooted frequently (< 4 blocks per run) or mined after BIP34 (#227,836+) cannot form continuous linear tracks; intersecting concurrent slopes within +-5 extraNonce tolerance can occasionally split."
            },
            {
              title: "Automatic Zero-API Workspace Acceleration",
              id: "neighbor_context",
              meta: "Investigate + Inspect",
              summary: "How Investigate and Inspect automatically read from era_index.sqlite before making remote network calls.",
              howItWorks: "Whenever era_index.sqlite exists (or a custom path is provided under Advanced Options), BitcoinFetcher queries local indexed heights first for +-N neighbor blocks and only falls back to Esplora / Bitcoin Core RPC for unindexed gaps.",
              accuracy: "Produces identical BlockRecord objects to live API fetches while eliminating 429 rate limits on repeated historical studies.",
              drawbacks: "Only accelerates pre-BIP34 neighbor block metadata; wallet transaction histories and BCH/BSV fork checks still require Esplora, Electrum, or RPC connectivity."
            }
          ]
        }
      ]
    }
  };

  /* ── SPA View, Mode Pop-up, Services Overview & Guide Subpage Routing ─── */
  const landingView = document.getElementById("view-landing");
  const appView = document.getElementById("view-app");
  let currentModeKey = null;
  let activeIntroModeKey = null;
  let guideReturnContext = "mode";

  function appendRichSpecItem(parentLi, tokens) {
    (tokens || []).forEach(function (tok) {
      if (tok && tok.code !== undefined) {
        parentLi.appendChild(el("code", "", tok.code));
      } else if (tok && tok.text !== undefined) {
        parentLi.appendChild(document.createTextNode(tok.text));
      }
    });
  }

  function closeModeIntroModal() {
    const modal = document.getElementById("mode-intro-modal");
    if (modal) modal.classList.add("hidden");
    activeIntroModeKey = null;
    const progModal = document.getElementById("analyze-progress-modal");
    if (!progModal || progModal.classList.contains("hidden")) {
      document.body.style.overflow = "";
    }
  }

  function openModeIntroModal(modeKey) {
    const guide = MODE_GUIDES[modeKey];
    const modal = document.getElementById("mode-intro-modal");
    if (!guide || !modal) return;
    activeIntroModeKey = modeKey;
    document.getElementById("mode-intro-eyebrow").textContent = guide.eyebrow;
    document.getElementById("mode-intro-title").textContent = guide.name + " Mode";
    document.getElementById("mode-intro-summary").textContent = guide.brief;

    const ul = document.getElementById("mode-intro-bullets");
    clearNode(ul);
    guide.highlights.forEach(function (txt) {
      ul.appendChild(el("li", "", txt));
    });

    document.body.style.overflow = "hidden";
    modal.classList.remove("hidden");
  }

  function renderServicesOverview() {
    const root = document.getElementById("services-overview-content");
    if (!root) return;
    clearNode(root);

    const topBar = el("div", "guide-topbar services-topbar");
    const backHomeBtn = el("button", "btn-secondary services-back-btn");
    backHomeBtn.type = "button";
    backHomeBtn.id = "services-back-home-btn";
    backHomeBtn.setAttribute("aria-label", "Back to Home");
    backHomeBtn.title = "Back to Home";
    backHomeBtn.innerHTML =
      '<svg class="back-btn-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="19" y1="12" x2="5" y2="12"></line><polyline points="12 19 5 12 12 5"></polyline></svg>' +
      '<span class="back-btn-label">Back to Home</span>';
    backHomeBtn.addEventListener("click", function () {
      navigateTo("/", true, { showIntro: false });
    });
    topBar.appendChild(backHomeBtn);
    topBar.appendChild(el("span", "pill pill-muted", "PLATFORM OVERVIEW \u00b7 3 SERVICES"));
    root.appendChild(topBar);

    const hero = el("div", "card services-hero greek-card-canvas");
    hero.innerHTML =
      '<!-- Unique Artwork #12: Parthenon Architrave & Continuous Meander Frieze -->' +
      '<svg class="greek-hero-frieze" viewBox="0 0 640 120" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
      '<g stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">' +
      '<polygon points="510,16 408,52 612,52" stroke-width="1" />' +
      '<line x1="402" y1="60" x2="618" y2="60" stroke-width="0.9" />' +
      '<path d="M430 60v48M462 60v48M494 60v48M526 60v48M558 60v48M590 60v48" stroke-width="0.8" opacity="0.65" />' +
      '<path d="M18 14h20v10h-10v-5h5M48 14h20v10h-10v-5h5M78 14h20v10h-10v-5h5M108 14h20v10h-10v-5h5M138 14h20v10h-10v-5h5" stroke-width="0.85" opacity="0.55" />' +
      '</g></svg>';
    hero.appendChild(el("div", "mode-modal-eyebrow", "FORENSIC CAPABILITIES"));
    hero.appendChild(el("h2", "guide-title", "MinerDNA Services"));
    hero.appendChild(
      el(
        "p",
        "guide-lead",
        "MinerDNA provides three specialized forensic workspaces covering multi-wallet entity attribution, single-target Satoshi/Patoshi auditing, and offline pre-BIP34 blockchain indexing. Select any service below to explore its full technical specification."
      )
    );
    root.appendChild(hero);

    const SERVICE_CARD_META = {
      compare: {
        ctaLabel: "Investigate Guide",
        /* Unique Artwork #9: Athena's Shield & Constellation Nodes Medallion */
        medallionSvg:
          '<svg class="service-greek-medallion" viewBox="0 0 88 88" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
          '<g stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">' +
          '<circle cx="44" cy="44" r="34" stroke-width="1" stroke-dasharray="3 4" />' +
          '<path d="M44 16l22 10v18c0 15-9.5 24-22 28-12.5-4-22-13-22-28V26l22-10z" stroke-width="1.15" />' +
          '<path d="M33 38l11-7 11 7-11 16-11-16z" stroke-width="0.9" />' +
          '<circle cx="44" cy="39" r="2.2" fill="currentColor" />' +
          '</g></svg>',
        btnGlyphSvg:
          '<svg class="btn-greek-glyph" viewBox="0 0 18 18" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="4.5" cy="9" r="2.2" /><circle cx="13.5" cy="4.8" r="2.2" /><circle cx="13.5" cy="13.2" r="2.2" /><line x1="6.5" y1="8.1" x2="11.5" y2="5.7" /><line x1="6.5" y1="9.9" x2="11.5" y2="12.3" /></svg>',
      },
      inspect: {
        ctaLabel: "Inspect Guide",
        /* Unique Artwork #10: Apollo's Classical Lyre & Sunburst Laurel Medallion */
        medallionSvg:
          '<svg class="service-greek-medallion" viewBox="0 0 88 88" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
          '<g stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">' +
          '<path d="M26 24c-6 8-6 26 2 34 4 4 10 6 16 6s12-2 16-6c8-8 8-26 2-34" stroke-width="1.15" />' +
          '<line x1="25" y1="26" x2="63" y2="26" stroke-width="1.1" />' +
          '<path d="M36 26v37M41.3 26v38M46.7 26v38M52 26v37" stroke-width="0.85" opacity="0.75" />' +
          '<path d="M30 64h28v6H30z" stroke-width="1" />' +
          '<path d="M44 10v8M31 13l3 6M57 13l-3 6" stroke-width="0.9" opacity="0.6" />' +
          '</g></svg>',
        btnGlyphSvg:
          '<svg class="btn-greek-glyph" viewBox="0 0 18 18" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="9" r="3" /><path d="M9 2v2.2M9 13.8V16M2 9h2.2M13.8 9H16M4.1 4.1l1.5 1.5M12.4 12.4l1.5 1.5M13.9 4.1l-1.5 1.5M5.6 12.4l-1.5 1.5" /></svg>',
      },
      era: {
        ctaLabel: "Era Index Guide",
        /* Unique Artwork #11: Hermes' Winged Archival Scroll & Ionic Volute Medallion */
        medallionSvg:
          '<svg class="service-greek-medallion" viewBox="0 0 88 88" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
          '<g stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">' +
          '<rect x="24" y="20" width="40" height="48" rx="4" stroke-width="1.1" />' +
          '<circle cx="24" cy="24" r="5" stroke-width="1" />' +
          '<circle cx="64" cy="64" r="5" stroke-width="1" />' +
          '<path d="M34 32h20M34 40h20M34 48h14M34 56h18" stroke-width="0.9" opacity="0.7" />' +
          '<path d="M12 36c6-6 12-4 12 2M76 48c-6 6-12 4-12-2" stroke-width="0.95" opacity="0.65" />' +
          '</g></svg>',
        btnGlyphSvg:
          '<svg class="btn-greek-glyph" viewBox="0 0 18 18" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 4.2h11M4.8 4.2v9.6M9 4.2v9.6M13.2 4.2v9.6M3.5 13.8h11" /><circle cx="3.8" cy="5.5" r="1.4" /><circle cx="14.2" cy="5.5" r="1.4" /></svg>',
      },
    };

    const grid = el("div", "services-grid");
    ["compare", "inspect", "era"].forEach(function (modeKey) {
      const guide = MODE_GUIDES[modeKey];
      const meta = SERVICE_CARD_META[modeKey];
      const box = el("div", "service-box greek-card-canvas");
      box.setAttribute("data-service", modeKey);
      if (meta && meta.medallionSvg) {
        box.insertAdjacentHTML("afterbegin", meta.medallionSvg);
      }

      const top = el("div", "service-box-top");
      top.appendChild(el("div", "service-box-eyebrow", guide.eyebrow));
      top.appendChild(el("h3", "service-box-title", guide.name + " Mode"));
      top.appendChild(el("p", "service-box-desc", guide.serviceSummary || guide.brief));
      box.appendChild(top);

      const foot = el("div", "service-box-footer");
      const techBtn = el("button", "btn-primary service-tech-btn greek-btn");
      techBtn.type = "button";
      techBtn.id = "service-tech-btn-" + modeKey;
      if (meta && meta.btnGlyphSvg) {
        techBtn.insertAdjacentHTML("beforeend", meta.btnGlyphSvg);
      }
      techBtn.appendChild(el("span", "", (meta && meta.ctaLabel) || (guide.name + " Guide")));
      const arrow = el("span", "cta-arrow", "\u2192");
      arrow.setAttribute("aria-hidden", "true");
      techBtn.appendChild(arrow);
      techBtn.addEventListener("click", function () {
        navigateTo(guide.guideRoute, true, { showIntro: false, from: "services" });
      });
      foot.appendChild(techBtn);
      box.appendChild(foot);

      grid.appendChild(box);
    });
    root.appendChild(grid);
  }

  function renderModeGuide(modeKey, returnContext) {
    const guide = MODE_GUIDES[modeKey] || MODE_GUIDES.compare;
    const fromServices = returnContext === "services";
    const root = document.getElementById("mode-guide-content");
    if (!root) return;
    clearNode(root);

    const topBar = el("div", "guide-topbar");
    const backBtn = el(
      "button",
      "btn-secondary",
      fromServices ? "\u2190 Back to Services" : "\u2190 Back to " + guide.name
    );
    backBtn.type = "button";
    backBtn.id = "guide-back-btn";
    backBtn.addEventListener("click", function () {
      if (fromServices) {
        navigateTo("/services", true, { showIntro: false });
      } else {
        navigateTo(guide.route, true, { showIntro: false });
      }
    });
    topBar.appendChild(backBtn);
    topBar.appendChild(el("span", "pill pill-muted", "TECHNICAL DOCUMENTATION \u00b7 " + guide.name.toUpperCase()));
    root.appendChild(topBar);

    const hero = el("div", "card guide-hero greek-card-canvas");
    hero.innerHTML =
      '<!-- Unique Artwork #13: Classical Olive Branch & Stylobate Crest -->' +
      '<svg class="greek-guide-crest" viewBox="0 0 260 120" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
      '<g stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">' +
      '<path d="M36 96C84 82 146 56 226 24" stroke-width="1.1" />' +
      '<path d="M84 78c-4-12 2-22 14-24-2 12-6 20-14 24zM126 60c-3-12 4-21 15-22-2 11-7 19-15 22zM168 44c-2-10 4-19 15-19-2 10-7 16-15 19z" stroke-width="0.9" />' +
      '<path d="M108 74c10 6 20 6 26-3-10-4-19-3-26 3zM152 56c10 5 19 4 24-4-9-4-17-2-24 4z" stroke-width="0.85" opacity="0.7" />' +
      '<line x1="20" y1="108" x2="242" y2="108" stroke-width="0.85" stroke-dasharray="4 6" opacity="0.55" />' +
      '</g></svg>';
    hero.appendChild(el("div", "mode-modal-eyebrow", guide.eyebrow));
    hero.appendChild(el("h2", "guide-title", guide.name + " \u2014 Technical Guide"));
    hero.appendChild(el("p", "guide-lead", guide.lead));

    if (guide.docsRoute) {
      const heroActions = el("div", "guide-hero-actions");
      const docsBtn = el("a", "btn-primary guide-docs-btn");
      docsBtn.id = "guide-docs-btn";
      docsBtn.href = guide.docsRoute;
      docsBtn.appendChild(el("span", "", "Open " + guide.name + " Docs"));
      const docsArrow = el("span", "cta-arrow", "\u2192");
      docsArrow.setAttribute("aria-hidden", "true");
      docsBtn.appendChild(docsArrow);
      heroActions.appendChild(docsBtn);
      hero.appendChild(heroActions);
    }

    if (guide.kpis && guide.kpis.length) {
      const kpiStrip = el("div", "guide-kpi-strip");
      guide.kpis.forEach(function (kpi) {
        const item = el("div", "guide-kpi-item");
        item.appendChild(el("div", "guide-kpi-val", kpi.val));
        item.appendChild(el("div", "guide-kpi-lbl", kpi.lbl));
        kpiStrip.appendChild(item);
      });
      hero.appendChild(kpiStrip);
    }
    root.appendChild(hero);

    const grid = el("div", "guide-grid");
    guide.sections.forEach(function (sec) {
      const secCard = el("div", "guide-section-card");
      secCard.appendChild(el("h3", "", sec.title));
      secCard.appendChild(el("p", "", sec.intro));
      const ul = el("ul", "guide-spec-list");
      (sec.bullets || []).forEach(function (tokens) {
        const li = el("li");
        appendRichSpecItem(li, tokens);
        ul.appendChild(li);
      });
      secCard.appendChild(ul);
      grid.appendChild(secCard);
    });
    root.appendChild(grid);

    if (guide.deepGroups && guide.deepGroups.length) {
      const deepWrap = el("div", "card guide-deep-section");
      const deepHeader = el("div", "guide-deep-header");
      const headCopy = el("div");
      headCopy.appendChild(el("h3", "guide-deep-heading", guide.deepHeading || "Detailed Technical Reference"));
      if (guide.deepSub) {
        headCopy.appendChild(el("p", "guide-deep-sub", guide.deepSub));
      }
      deepHeader.appendChild(headCopy);

      const allDetails = [];
      let allExpanded = false;
      const toggleAllBtn = el("button", "btn-secondary", "Expand All");
      toggleAllBtn.type = "button";
      toggleAllBtn.id = "guide-toggle-all-btn";
      toggleAllBtn.addEventListener("click", function () {
        allExpanded = !allExpanded;
        allDetails.forEach(function (d) { animateDetailsDrawer(d, allExpanded); });
        toggleAllBtn.textContent = allExpanded ? "Collapse All" : "Expand All";
      });
      deepHeader.appendChild(toggleAllBtn);
      deepWrap.appendChild(deepHeader);

      guide.deepGroups.forEach(function (grp) {
        const grpBox = el("div", "guide-deep-group");
        grpBox.appendChild(el("h4", "guide-deep-group-title", grp.title));
        const list = el("div", "guide-dropdown-list");

        (grp.items || []).forEach(function (item) {
          const det = el("details", "guide-dropdown");
          allDetails.push(det);

          const sum = el("summary", "guide-dropdown-summary");
          const left = el("div", "guide-dropdown-left");
          left.appendChild(el("span", "guide-dropdown-title", item.title));
          if (item.id) left.appendChild(el("span", "guide-dropdown-id", item.id));
          sum.appendChild(left);

          const right = el("div", "guide-dropdown-right");
          if (item.meta) right.appendChild(el("span", "guide-dropdown-meta", item.meta));
          const caret = el("span", "guide-dropdown-caret", "\u25be");
          caret.setAttribute("aria-hidden", "true");
          right.appendChild(caret);
          sum.appendChild(right);
          det.appendChild(sum);

          const body = el("div", "guide-dropdown-body");
          if (item.summary) {
            body.appendChild(el("p", "guide-dropdown-summary-text", item.summary));
          }
          const dGrid = el("div", "guide-detail-grid");
          if (item.howItWorks) {
            const bHow = el("div", "guide-detail-block full-span");
            bHow.appendChild(el("div", "guide-detail-label", "How It Works & Exact Thresholds"));
            bHow.appendChild(el("p", "", item.howItWorks));
            dGrid.appendChild(bHow);
          }
          if (item.accuracy) {
            const bAcc = el("div", "guide-detail-block");
            bAcc.appendChild(el("div", "guide-detail-label", "Accuracy & Evidentiary Strength"));
            bAcc.appendChild(el("p", "", item.accuracy));
            dGrid.appendChild(bAcc);
          }
          if (item.drawbacks) {
            const bDraw = el("div", "guide-detail-block");
            bDraw.appendChild(el("div", "guide-detail-label", "Drawbacks & Guardrails"));
            bDraw.appendChild(el("p", "", item.drawbacks));
            dGrid.appendChild(bDraw);
          }
          body.appendChild(dGrid);
          det.appendChild(body);
          list.appendChild(det);
        });

        grpBox.appendChild(list);
        deepWrap.appendChild(grpBox);
      });

      root.appendChild(deepWrap);
    }

    const bottomCard = el("div", "card guide-footer-cta");
    bottomCard.appendChild(el("span", "status-note", "Ready to run " + guide.name + "? Open the interactive workspace or dive deeper in MinerDNA Docs."));
    const bottomActions = el("div", "guide-footer-actions");
    if (guide.docsRoute) {
      const footerDocsBtn = el("a", "btn-secondary guide-docs-link", "Open " + guide.name + " Docs \u2192");
      footerDocsBtn.id = "guide-footer-docs-btn";
      footerDocsBtn.href = guide.docsRoute;
      bottomActions.appendChild(footerDocsBtn);
    }
    const openWsBtn = el("button", "btn-primary", "Open " + guide.name + " Workspace");
    openWsBtn.type = "button";
    openWsBtn.addEventListener("click", function () {
      navigateTo(guide.route, true, { showIntro: false });
    });
    bottomActions.appendChild(openWsBtn);
    bottomCard.appendChild(bottomActions);
    root.appendChild(bottomCard);
  }

  function setActiveTab(tabName, highlightTabName) {
    const navTarget = highlightTabName !== undefined ? highlightTabName : tabName;
    document.querySelectorAll(".tab-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-tab") === navTarget);
    });
    document.querySelectorAll(".tab-panel").forEach(function (p) {
      p.classList.toggle("active", p.id === "panel-" + tabName);
    });
    if (tabName === "era") {
      loadEraStatus();
    }
  }

  const DOCS_RETURN_STORAGE_KEY = "minerdna-docs-return";

  function describeMinerDnaRoute(pathname, search) {
    const clean = (pathname || "/").replace(/\/+$/, "") || "/";
    const q = search || "";
    const labelMap = {
      "/": "Home",
      "/services": "Services",
      "/investigate": "Investigate",
      "/inspect": "Inspect",
      "/era-index": "Era Index",
      "/guide/investigate": "Investigate Guide",
      "/guide/inspect": "Inspect Guide",
      "/guide/era-index": "Era Index Guide",
    };
    const label = labelMap[clean] || "MinerDNA";
    return { path: clean + q, label: label };
  }

  function recordDocsReturnLocation(pathname, search) {
    const p = pathname || (window.location && window.location.pathname) || "/";
    if (p === "/docs" || p.indexOf("/docs/") === 0) return;
    const s = search !== undefined ? search : ((window.location && window.location.search) || "");
    try {
      sessionStorage.setItem(DOCS_RETURN_STORAGE_KEY, JSON.stringify(describeMinerDnaRoute(p, s)));
    } catch (_e) {}
  }

  document.addEventListener("click", function (ev) {
    const target = ev.target;
    if (!target || typeof target.closest !== "function") return;
    const link = target.closest("a[href]");
    if (!link) return;
    const href = link.getAttribute("href") || "";
    if (href === "/docs" || href.indexOf("/docs/") === 0) {
      recordDocsReturnLocation();
      try {
        const mode = document.documentElement.classList.contains("dark") ? "dark" : "light";
        localStorage.setItem(THEME_STORAGE_KEY, mode);
        localStorage.setItem("theme", mode);
      } catch (_e) {}
    }
  });

  function navigateTo(routePath, pushState, options) {
    const raw = routePath || "/";
    const qIdx = raw.indexOf("?");
    const norm = (qIdx !== -1 ? raw.slice(0, qIdx) : raw) || "/";
    const queryStr = qIdx !== -1 ? raw.slice(qIdx) : "";
    const opts = options || {};
    const inferredFrom =
      opts.from ||
      (queryStr.indexOf("from=services") !== -1 ? "services" : null) ||
      (!pushState && window.location.search.indexOf("from=services") !== -1 ? "services" : null) ||
      (!pushState && window.history && window.history.state && window.history.state.from ? window.history.state.from : null) ||
      "mode";

    const urlOut = norm.indexOf("/guide/") === 0 && inferredFrom === "services" ? norm + "?from=services" : norm;
    if (pushState && window.history && window.history.pushState) {
      window.history.pushState({ path: norm, from: inferredFrom }, "", urlOut);
    }
    recordDocsReturnLocation(norm, norm.indexOf("/guide/") === 0 && inferredFrom === "services" ? "?from=services" : "");
    if (norm === "/") {
      closeModeIntroModal();
      currentModeKey = null;
      guideReturnContext = "mode";
      landingView.classList.remove("hidden");
      appView.classList.add("hidden");
      return;
    }
    landingView.classList.add("hidden");
    appView.classList.remove("hidden");

    if (norm === "/services") {
      closeModeIntroModal();
      currentModeKey = null;
      guideReturnContext = "services";
      setActiveTab("services", "__none__");
      renderServicesOverview();
      if (window.scrollTo) window.scrollTo({ top: 0, behavior: "smooth" });
      return;
    }

    if (norm.indexOf("/guide/") === 0) {
      closeModeIntroModal();
      const gSlug = norm.slice("/guide/".length);
      const guideKey = gSlug === "inspect" ? "inspect" : gSlug === "era-index" ? "era" : "compare";
      currentModeKey = guideKey;
      guideReturnContext = inferredFrom === "services" ? "services" : "mode";
      setActiveTab("guide", guideReturnContext === "services" ? "__none__" : guideKey);
      renderModeGuide(guideKey, guideReturnContext);
      if (window.scrollTo) window.scrollTo({ top: 0, behavior: "smooth" });
      return;
    }

    guideReturnContext = "mode";
    const nextMode = norm === "/inspect" ? "inspect" : norm === "/era-index" ? "era" : "compare";
    currentModeKey = nextMode;
    setActiveTab(nextMode, nextMode);
    if (opts.showIntro) {
      openModeIntroModal(nextMode);
    }
  }

  const modeIntroModalEl = document.getElementById("mode-intro-modal");
  const modeIntroDismissBtn = document.getElementById("mode-intro-dismiss");
  const modeIntroLearnBtn = document.getElementById("mode-intro-learn-more");
  if (modeIntroDismissBtn) {
    modeIntroDismissBtn.addEventListener("click", closeModeIntroModal);
  }
  if (modeIntroModalEl) {
    modeIntroModalEl.addEventListener("click", function (ev) {
      if (ev.target === modeIntroModalEl) {
        closeModeIntroModal();
      }
    });
  }
  if (modeIntroLearnBtn) {
    modeIntroLearnBtn.addEventListener("click", function () {
      const targetKey = activeIntroModeKey || currentModeKey || "compare";
      const guide = MODE_GUIDES[targetKey];
      closeModeIntroModal();
      if (guide) {
        navigateTo(guide.guideRoute, true, { showIntro: false, from: "mode" });
      }
    });
  }
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && modeIntroModalEl && !modeIntroModalEl.classList.contains("hidden")) {
      closeModeIntroModal();
    }
  });

  window.addEventListener("popstate", function (ev) {
    closeModeIntroModal();
    const stFrom = ev && ev.state && ev.state.from ? ev.state.from : undefined;
    navigateTo(window.location.pathname + window.location.search, false, { showIntro: false, from: stFrom });
  });

  document.getElementById("cta-start-investigating").addEventListener("click", function () {
    const shouldShow = currentModeKey !== "compare";
    navigateTo("/investigate", true, { showIntro: shouldShow });
    const activeInput = document.getElementById("active-wallet-addr");
    if (activeInput) activeInput.focus();
  });

  document.getElementById("cta-inspect-single").addEventListener("click", function () {
    const shouldShow = currentModeKey !== "inspect";
    navigateTo("/inspect", true, { showIntro: shouldShow });
  });

  const learnMoreServicesBtn = document.getElementById("cta-learn-more-services");
  if (learnMoreServicesBtn) {
    learnMoreServicesBtn.addEventListener("click", function () {
      navigateTo("/services", true, { showIntro: false });
    });
  }

  document.getElementById("app-brand-home").addEventListener("click", function (ev) {
    ev.preventDefault();
    navigateTo("/", true, { showIntro: false });
  });

  document.getElementById("landing-brand-link").addEventListener("click", function (ev) {
    ev.preventDefault();
    navigateTo("/", true, { showIntro: false });
  });

  document.querySelectorAll(".tab-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const targetTab = btn.getAttribute("data-tab");
      const route = targetTab === "inspect" ? "/inspect" : targetTab === "era" ? "/era-index" : "/investigate";
      const shouldShow = currentModeKey !== targetTab;
      navigateTo(route, true, { showIntro: shouldShow });
    });
  });

  /* ── Progressive Wallet Entry Bar & Collapsible Entered Wallets Dropdown ─ */
  let nextWalletId = 1;
  let walletSavedDropdownOpen = false;
  let walletEntries = [
    { id: nextWalletId++, address: "", label: "", expanded: true, isNew: true },
  ];

  function countReadyWallets() {
    let count = 0;
    walletEntries.forEach(function (item) {
      if (item.expanded) {
        const inp = document.getElementById("active-wallet-addr");
        const val = inp ? inp.value.trim() : item.address.trim();
        if (val) count += 1;
      } else if (item.address.trim()) {
        count += 1;
      }
    });
    return count;
  }

  /* ── CRT-Animated Dismissible Notice & Warning Banners ────────────────── */
  const CRT_NOTICE_ANIM_MS = 420;
  const CRT_NOTICE_DURATIONS = {
    info: 3200,
    medium: 4200,
    high: 5000,
  };
  const crtNoticeStates = new Map();
  let lastScaleWarningKey = null;

  function getCrtNoticeState(box) {
    let st = crtNoticeStates.get(box);
    if (!st) {
      st = { autoTimer: null, animTimer: null, shuttingOff: false };
      crtNoticeStates.set(box, st);
    }
    return st;
  }

  function clearCrtNoticeTimers(st) {
    if (st.autoTimer) {
      clearTimeout(st.autoTimer);
      st.autoTimer = null;
    }
    if (st.animTimer) {
      clearTimeout(st.animTimer);
      st.animTimer = null;
    }
  }

  function dismissCrtNotice(box, immediate) {
    if (!box) return;
    const st = getCrtNoticeState(box);
    if (immediate || box.classList.contains("hidden")) {
      clearCrtNoticeTimers(st);
      st.shuttingOff = false;
      box.classList.remove("is-crt-turn-on", "is-crt-shutoff");
      box.classList.add("hidden");
      clearNode(box);
      return;
    }
    if (st.shuttingOff) return;
    clearCrtNoticeTimers(st);
    st.shuttingOff = true;
    box.classList.remove("is-crt-turn-on");
    void box.offsetWidth;
    box.classList.add("is-crt-shutoff");
    st.animTimer = setTimeout(function () {
      st.animTimer = null;
      st.shuttingOff = false;
      box.classList.remove("is-crt-shutoff");
      box.classList.add("hidden");
      clearNode(box);
    }, CRT_NOTICE_ANIM_MS);
  }

  function showCrtNotice(box, text, importance) {
    if (!box) return;
    const st = getCrtNoticeState(box);
    clearCrtNoticeTimers(st);
    st.shuttingOff = false;

    clearNode(box);
    box.classList.add("crt-notice-banner");

    const closeBtn = el("button", "notice-dismiss-btn", "\u00d7");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Dismiss message");
    closeBtn.title = "Dismiss";
    closeBtn.addEventListener("click", function () {
      dismissCrtNotice(box, false);
    });

    const msgSpan = el("span", "notice-banner-text", text);
    box.appendChild(closeBtn);
    box.appendChild(msgSpan);

    box.classList.remove("hidden", "is-crt-shutoff", "is-crt-turn-on");
    void box.offsetWidth;
    box.classList.add("is-crt-turn-on");

    st.animTimer = setTimeout(function () {
      st.animTimer = null;
      box.classList.remove("is-crt-turn-on");
    }, CRT_NOTICE_ANIM_MS);

    const holdMs = CRT_NOTICE_DURATIONS[importance] || CRT_NOTICE_DURATIONS.info;
    st.autoTimer = setTimeout(function () {
      st.autoTimer = null;
      dismissCrtNotice(box, false);
    }, holdMs);
  }

  function updateWalletCounter() {
    const badge = document.getElementById("wallet-count-badge");
    const n = countReadyWallets();
    badge.textContent = n === 1 ? "1 wallet" : n + " wallets";

    const warnBox = document.getElementById("wallet-scale-warning");
    if (!warnBox) return;
    if (n > 10) {
      const pairs = (n * (n - 1)) / 2;
      const severity = n >= 25 ? "high" : "medium";
      const warnKey = n + ":" + severity;
      if (warnKey !== lastScaleWarningKey) {
        lastScaleWarningKey = warnKey;
        const msg = n >= 25
          ? "Large batch warning: " + n + " wallets (" + pairs + " pairwise comparisons). As the number increases, lookups and forensic checks become slower and may take longer than expected \u2014 consider disabling Deep Analysis or using a local node / Era Index."
          : "Performance notice: " + n + " wallets (" + pairs + " pairwise comparisons). As the number increases, fetching and analysis become slower and may take longer than expected.";
        showCrtNotice(warnBox, msg, severity);
      }
    } else {
      lastScaleWarningKey = null;
      dismissCrtNotice(warnBox, false);
    }
  }

  function ensureTrailingActiveBox() {
    const hasExpanded = walletEntries.some(function (w) { return w.expanded; });
    if (!hasExpanded) {
      walletEntries.push({ id: nextWalletId++, address: "", label: "", expanded: true, isNew: true });
    }
  }

  function commitActiveBoxAndAddMore() {
    hideError("compare-error");
    const activeIdx = walletEntries.findIndex(function (w) { return w.expanded; });
    if (activeIdx === -1) {
      ensureTrailingActiveBox();
      renderWalletStack(true);
      return;
    }

    const addrInp = document.getElementById("active-wallet-addr");
    const lblInp = document.getElementById("active-wallet-label");
    const addr = addrInp ? addrInp.value.trim() : "";
    const lbl = lblInp ? lblInp.value.trim() : "";

    if (!addr) {
      if (addrInp) {
        addrInp.classList.add("input-error");
        addrInp.focus();
      }
      return;
    }

    const dup = walletEntries.some(function (w, idx) {
      return idx !== activeIdx && !w.expanded && w.address.trim() === addr;
    });
    if (dup) {
      showError("compare-error", "Target already in list: " + addr);
      if (addrInp) addrInp.focus();
      return;
    }

    const totalExisting = walletEntries.filter(function (w, idx) {
      return idx !== activeIdx && Boolean(w.address.trim());
    }).length;
    if (totalExisting >= MAX_WALLETS) {
      showError("compare-error", "Maximum " + MAX_WALLETS + " wallets per comparison reached.");
      if (addrInp) addrInp.focus();
      return;
    }

    walletEntries[activeIdx].address = addr;
    walletEntries[activeIdx].label = lbl;
    walletEntries[activeIdx].expanded = false;
    walletEntries[activeIdx].isNew = false;

    const existingEmpty = walletEntries.find(function (w) { return w.isNew && !w.address.trim(); });
    if (existingEmpty) {
      existingEmpty.expanded = true;
    } else {
      walletEntries.push({ id: nextWalletId++, address: "", label: "", expanded: true, isNew: true });
    }
    renderWalletStack(true);
  }

  function collectTargetsAndLabels() {
    hideError("compare-error");
    // Sync currently typed active box if non-empty
    const activeIdx = walletEntries.findIndex(function (w) { return w.expanded; });
    if (activeIdx !== -1) {
      const addrInp = document.getElementById("active-wallet-addr");
      const lblInp = document.getElementById("active-wallet-label");
      if (addrInp) walletEntries[activeIdx].address = addrInp.value.trim();
      if (lblInp) walletEntries[activeIdx].label = lblInp.value.trim();
    }

    const targets = [];
    const labelMap = {};
    const seen = new Set();
    walletEntries.forEach(function (w) {
      const a = String(w.address || "").trim();
      const l = String(w.label || "").trim();
      if (a && !seen.has(a)) {
        seen.add(a);
        targets.push(a);
        if (l) labelMap[a] = l;
      }
    });
    return { targets: targets, labelMap: labelMap };
  }

  function loadWalletsIntoStack(items) {
    nextWalletId = 1;
    walletSavedDropdownOpen = false;
    walletEntries = (items || []).map(function (it) {
      return {
        id: nextWalletId++,
        address: String(it.address || "").trim(),
        label: String(it.label || "").trim(),
        expanded: false,
        isNew: false,
      };
    }).filter(function (w) { return Boolean(w.address); });
    walletEntries.push({ id: nextWalletId++, address: "", label: "", expanded: true, isNew: true });
    renderWalletStack(false);
  }

  function renderWalletStack(focusActive) {
    const stack = document.getElementById("wallet-stack");
    clearNode(stack);

    ensureTrailingActiveBox();

    const savedEntries = walletEntries.filter(function (e) {
      return !e.expanded && Boolean(e.address.trim());
    });

    const activeEntry = walletEntries.find(function (e) { return e.expanded; }) || walletEntries[walletEntries.length - 1];

    /* Active Entry Bar Card */
    const activeCard = el("div", "wallet-row-active");
    const grid = el("div", "wallet-active-grid");

    const addrWrap = el("div", "wallet-active-field");
    const addrLbl = el("label", "", activeEntry.isNew ? "Wallet Address / Block" : "Edit Wallet Address / Block");
    addrLbl.setAttribute("for", "active-wallet-addr");
    const addrInput = el("input");
    addrInput.type = "text";
    addrInput.id = "active-wallet-addr";
    addrInput.spellcheck = false;
    addrInput.value = activeEntry.address;
    addrInput.placeholder = "Enter Bitcoin address (1..., 3..., bc1q...) or block:<height>";
    addrInput.addEventListener("input", function () {
      addrInput.classList.remove("input-error");
      updateWalletCounter();
    });
    addrInput.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") {
        ev.preventDefault();
        commitActiveBoxAndAddMore();
      }
    });
    addrWrap.appendChild(addrLbl);
    addrWrap.appendChild(addrInput);

    const lblWrap = el("div", "wallet-active-field");
    const lblTag = el("label", "", "Label (Optional)");
    lblTag.setAttribute("for", "active-wallet-label");
    const lblInput = el("input");
    lblInput.type = "text";
    lblInput.id = "active-wallet-label";
    lblInput.value = activeEntry.label;
    lblInput.placeholder = "e.g. Satoshi Block 9";
    lblInput.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") {
        ev.preventDefault();
        commitActiveBoxAndAddMore();
      }
    });
    lblWrap.appendChild(lblTag);
    lblWrap.appendChild(lblInput);

    const actionBtn = el("button", "btn-add-more", activeEntry.isNew ? "+ Add More" : "Save Row");
    actionBtn.type = "button";
    actionBtn.id = "wallet-add-more-btn";
    actionBtn.addEventListener("click", commitActiveBoxAndAddMore);

    grid.appendChild(addrWrap);
    grid.appendChild(lblWrap);
    grid.appendChild(actionBtn);
    activeCard.appendChild(grid);

    const hintTxt = activeEntry.isNew
      ? "Press Enter or click + Add More to store this wallet inside the entered wallets dropdown."
      : "Edit address or label above, then click Save Row.";
    activeCard.appendChild(el("div", "wallet-input-hint", hintTxt));

    /* Collapsible Dropdown of Added Wallets inside Entry Bar */
    const dropdownWrap = el("div", "wallet-saved-dropdown");
    dropdownWrap.id = "wallet-saved-dropdown";

    const latest = savedEntries.length > 0 ? savedEntries[savedEntries.length - 1] : null;
    const latestText = latest
      ? (latest.label ? latest.label : shortAddr(latest.address, 18))
      : "None yet";

    const toggleBtn = el("button", "wallet-saved-toggle");
    toggleBtn.type = "button";
    toggleBtn.id = "wallet-saved-toggle";
    toggleBtn.setAttribute("aria-expanded", walletSavedDropdownOpen ? "true" : "false");
    toggleBtn.setAttribute("aria-controls", "wallet-saved-list");

    const tLeft = el("span", "wallet-saved-toggle-left");
    tLeft.appendChild(el("span", "wallet-saved-count-pill", String(savedEntries.length)));
    tLeft.appendChild(el("span", "", savedEntries.length === 1 ? "Added Wallet" : "Added Wallets"));
    tLeft.appendChild(
      el(
        "span",
        "wallet-saved-preview",
        latest ? "\u00b7 Latest: " + latestText : "\u00b7 Click to view saved entries"
      )
    );
    toggleBtn.appendChild(tLeft);

    const tRight = el("span", "wallet-saved-toggle-right");
    const tActionLbl = el("span", "", walletSavedDropdownOpen ? "Hide" : "Show");
    tRight.appendChild(tActionLbl);
    const tCaret = el("span", "wallet-saved-caret", "\u25be");
    tCaret.setAttribute("aria-hidden", "true");
    tRight.appendChild(tCaret);
    toggleBtn.appendChild(tRight);

    const drawer = el("div", "wallet-saved-drawer" + (walletSavedDropdownOpen ? " is-open" : ""));
    const drawerClip = el("div", "wallet-saved-drawer-clip");
    const menu = el("div", "wallet-saved-menu");
    menu.id = "wallet-saved-list";
    menu.setAttribute("aria-hidden", walletSavedDropdownOpen ? "false" : "true");

    toggleBtn.addEventListener("click", function () {
      walletSavedDropdownOpen = !walletSavedDropdownOpen;
      toggleBtn.setAttribute("aria-expanded", walletSavedDropdownOpen ? "true" : "false");
      tActionLbl.textContent = walletSavedDropdownOpen ? "Hide" : "Show";
      drawer.classList.toggle("is-open", walletSavedDropdownOpen);
      menu.setAttribute("aria-hidden", walletSavedDropdownOpen ? "false" : "true");
    });

    if (savedEntries.length === 0) {
      menu.appendChild(
        el("div", "wallet-saved-empty", "No wallets added yet. Enter a wallet address above and click + Add More.")
      );
    } else {
      savedEntries.forEach(function (entry, idx) {
        const row = el("div", "wallet-row-mini");

        const main = el("div", "wallet-mini-main");
        main.appendChild(el("span", "wallet-idx-pill", "#" + (idx + 1)));
        const addrSpan = el("span", "wallet-mini-addr", entry.address);
        addrSpan.title = entry.address;
        main.appendChild(addrSpan);
        if (entry.label) {
          main.appendChild(el("span", "wallet-mini-label", entry.label));
        }
        row.appendChild(main);

        const acts = el("div", "wallet-mini-actions");
        const editBtn = el("button", "btn-tiny", "Edit");
        editBtn.type = "button";
        editBtn.addEventListener("click", function () {
          const curExpanded = walletEntries.findIndex(function (w) { return w.expanded; });
          if (curExpanded !== -1) {
            const curAddrInp = document.getElementById("active-wallet-addr");
            const curLblInp = document.getElementById("active-wallet-label");
            const typedAddr = curAddrInp ? curAddrInp.value.trim() : "";
            const typedLbl = curLblInp ? curLblInp.value.trim() : "";
            if (typedAddr) {
              walletEntries[curExpanded].address = typedAddr;
              walletEntries[curExpanded].label = typedLbl;
              walletEntries[curExpanded].expanded = false;
              walletEntries[curExpanded].isNew = false;
            } else if (walletEntries[curExpanded].isNew) {
              walletEntries.splice(curExpanded, 1);
            } else {
              walletEntries[curExpanded].expanded = false;
            }
          }
          const targetIdx = walletEntries.indexOf(entry);
          if (targetIdx !== -1) {
            walletEntries[targetIdx].expanded = true;
          }
          renderWalletStack(true);
        });

        const delBtn = el("button", "btn-tiny", "\u00d7");
        delBtn.type = "button";
        delBtn.title = "Remove wallet";
        delBtn.addEventListener("click", function () {
          const rmIdx = walletEntries.indexOf(entry);
          if (rmIdx !== -1) walletEntries.splice(rmIdx, 1);
          renderWalletStack(false);
        });

        acts.appendChild(editBtn);
        acts.appendChild(delBtn);
        row.appendChild(acts);
        menu.appendChild(row);
      });
    }

    drawerClip.appendChild(menu);
    drawer.appendChild(drawerClip);
    dropdownWrap.appendChild(toggleBtn);
    dropdownWrap.appendChild(drawer);
    activeCard.appendChild(dropdownWrap);

    stack.appendChild(activeCard);
    if (focusActive) {
      setTimeout(function () {
        const node = document.getElementById("active-wallet-addr");
        if (node) node.focus();
      }, 0);
    }

    updateWalletCounter();
  }

  /* ── Excel (.xlsx) & JSON Import Handlers ──────────────────────────────── */
  function showImportNotice(text, importance) {
    const box = document.getElementById("import-notice");
    showCrtNotice(box, text, importance || "info");
  }

  function hideImportNotice(immediate) {
    const box = document.getElementById("import-notice");
    dismissCrtNotice(box, immediate !== false);
  }

  async function handleWalletImportFile(file) {
    if (!file) return;
    hideError("compare-error");
    hideImportNotice();
    try {
      const buf = await file.arrayBuffer();
      const b64 = arrayBufferToBase64(buf);
      const res = await apiJson("/api/import-wallets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: file.name,
          content_base64: b64,
        }),
      });
      const existing = collectTargetsAndLabels();
      const mergedMap = new Map();
      existing.targets.forEach(function (addr) {
        mergedMap.set(addr, existing.labelMap[addr] || "");
      });
      (res.wallets || []).forEach(function (w) {
        if (!mergedMap.has(w.address)) {
          mergedMap.set(w.address, w.label || "");
        } else if (w.label && !mergedMap.get(w.address)) {
          mergedMap.set(w.address, w.label);
        }
      });
      const mergedList = [];
      mergedMap.forEach(function (lbl, addr) {
        mergedList.push({ address: addr, label: lbl });
      });
      loadWalletsIntoStack(mergedList.slice(0, MAX_WALLETS));
      let msg = "Imported " + (res.wallets || []).length + " wallet(s) from " + file.name + " (" + String(res.format || "").toUpperCase() + ").";
      const hasSkipped = Boolean(res.skipped && res.skipped.length);
      if (hasSkipped) {
        msg += " Skipped " + res.skipped.length + " invalid/duplicate/overflow row(s).";
      }
      showImportNotice(msg, hasSkipped ? "medium" : "info");
    } catch (err) {
      showError("compare-error", err.message);
    }
  }

  const fileInput = document.getElementById("wallet-file-input");
  const importZone = document.getElementById("wallet-import-zone");

  document.getElementById("wallet-file-btn").addEventListener("click", function () {
    fileInput.click();
  });

  fileInput.addEventListener("change", function () {
    if (fileInput.files && fileInput.files[0]) {
      handleWalletImportFile(fileInput.files[0]);
      fileInput.value = "";
    }
  });

  importZone.addEventListener("dragover", function (ev) {
    ev.preventDefault();
    importZone.classList.add("drag-over");
  });

  importZone.addEventListener("dragleave", function () {
    importZone.classList.remove("drag-over");
  });

  importZone.addEventListener("drop", function (ev) {
    ev.preventDefault();
    importZone.classList.remove("drag-over");
    if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0]) {
      handleWalletImportFile(ev.dataTransfer.files[0]);
    }
  });

  document.getElementById("wallet-clear-all").addEventListener("click", function () {
    hideError("compare-error");
    hideImportNotice();
    nextWalletId = 1;
    walletSavedDropdownOpen = false;
    walletEntries = [{ id: nextWalletId++, address: "", label: "", expanded: true, isNew: true }];
    renderWalletStack(true);
  });

  /* ── Arkham Toggle & Metadata Presets ──────────────────────────────────── */
  function bindArkhamToggle(chkId, wrapId) {
    const chk = document.getElementById(chkId);
    const wrap = document.getElementById(wrapId);
    if (!chk || !wrap) return;
    chk.addEventListener("change", function () {
      wrap.classList.toggle("visible", chk.checked);
      wrap.setAttribute("aria-hidden", chk.checked ? "false" : "true");
    });
  }
  bindArkhamToggle("compare-arkham", "compare-arkham-key-wrap");
  bindArkhamToggle("inspect-arkham", "inspect-arkham-key-wrap");

  /* ── Custom Pull-Down Drawer Select (Trace Hops) ──────────────────────── */
  const hopsSelect = document.getElementById("compare-hops");
  const hopsDropdown = document.getElementById("hops-dropdown");
  const hopsToggleBtn = document.getElementById("hops-toggle-btn");
  const hopsTriggerLabel = document.getElementById("hops-trigger-label");
  const hopsMenu = document.getElementById("hops-menu");

  function syncHopsDropdown() {
    if (!hopsSelect || !hopsMenu || !hopsTriggerLabel) return;
    const curVal = String(hopsSelect.value || "2");
    let matchedText = curVal + " hops";
    hopsMenu.querySelectorAll(".custom-select-option").forEach(function (opt) {
      const isSel = opt.getAttribute("data-value") === curVal;
      opt.classList.toggle("is-selected", isSel);
      opt.setAttribute("aria-selected", isSel ? "true" : "false");
      if (isSel) matchedText = opt.textContent;
    });
    hopsTriggerLabel.textContent = matchedText;
  }

  function openHopsMenu() {
    if (!hopsDropdown || !hopsMenu || !hopsToggleBtn) return;
    closeScenariosMenu();
    hopsDropdown.classList.add("open");
    hopsToggleBtn.setAttribute("aria-expanded", "true");
    hopsMenu.setAttribute("aria-hidden", "false");
  }

  function closeHopsMenu() {
    if (!hopsDropdown || !hopsMenu || !hopsToggleBtn) return;
    hopsDropdown.classList.remove("open");
    hopsToggleBtn.setAttribute("aria-expanded", "false");
    hopsMenu.setAttribute("aria-hidden", "true");
  }

  if (hopsToggleBtn && hopsMenu && hopsSelect) {
    syncHopsDropdown();
    hopsToggleBtn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      if (hopsDropdown.classList.contains("open")) {
        closeHopsMenu();
      } else {
        openHopsMenu();
      }
    });
    hopsMenu.querySelectorAll(".custom-select-option").forEach(function (opt) {
      opt.addEventListener("click", function () {
        const val = opt.getAttribute("data-value");
        if (val) {
          hopsSelect.value = val;
          syncHopsDropdown();
        }
        closeHopsMenu();
      });
    });
  }

  /* ── Quick Tests on Scenarios Dropdown ────────────────────────────────── */
  const scenariosDropdown = document.getElementById("scenarios-dropdown");
  const scenariosToggleBtn = document.getElementById("scenarios-toggle-btn");
  const scenariosMenu = document.getElementById("compare-presets");

  function openScenariosMenu() {
    if (!scenariosDropdown || !scenariosMenu || !scenariosToggleBtn) return;
    closeHopsMenu();
    scenariosDropdown.classList.add("open");
    scenariosMenu.setAttribute("aria-hidden", "false");
    scenariosToggleBtn.setAttribute("aria-expanded", "true");
  }

  function closeScenariosMenu() {
    if (!scenariosDropdown || !scenariosMenu || !scenariosToggleBtn) return;
    scenariosDropdown.classList.remove("open");
    scenariosMenu.setAttribute("aria-hidden", "true");
    scenariosToggleBtn.setAttribute("aria-expanded", "false");
  }

  if (scenariosToggleBtn) {
    scenariosToggleBtn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      const isOpen = scenariosDropdown.classList.contains("open");
      if (isOpen) {
        closeScenariosMenu();
      } else {
        openScenariosMenu();
      }
    });
  }

  document.addEventListener("click", function (ev) {
    if (scenariosDropdown && !scenariosDropdown.contains(ev.target)) {
      closeScenariosMenu();
    }
    if (hopsDropdown && !hopsDropdown.contains(ev.target)) {
      closeHopsMenu();
    }
  });

  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      closeScenariosMenu();
      closeHopsMenu();
    }
  });

  async function initMeta() {
    try {
      const health = await apiJson("/api/health");
      if (health.arkham_env_configured) {
        document.getElementById("compare-arkham-hint").textContent =
          "Server ARKHAM_API_KEY detected; leave blank to use it or override per request.";
      }
    } catch (_e) {}

    try {
      const data = await apiJson("/api/presets");
      const wrap = document.getElementById("compare-presets");
      clearNode(wrap);
      (data.presets || []).forEach(function (preset) {
        const itemBtn = el("button", "scenario-item");
        itemBtn.type = "button";
        itemBtn.setAttribute("role", "menuitem");

        const topRow = el("div", "scenario-item-top");
        topRow.appendChild(el("span", "scenario-title", preset.title));
        const count = (preset.targets || []).length;
        topRow.appendChild(el("span", "pill pill-muted", count + " wallets"));
        itemBtn.appendChild(topRow);

        if (preset.subtitle) {
          itemBtn.appendChild(el("div", "scenario-sub", preset.subtitle));
        }

        itemBtn.addEventListener("click", function () {
          hideError("compare-error");
          const labels = preset.labels || {};
          const items = (preset.targets || []).map(function (t) {
            return { address: t, label: labels[t] || "" };
          });
          loadWalletsIntoStack(items);
          document.getElementById("compare-deep").checked = Boolean(preset.deep);
          document.getElementById("compare-hops").value = String(preset.trace_hops || 1);
          syncHopsDropdown();
          document.getElementById("compare-neighbor-window").value = String(preset.neighbor_window || 0);
          closeScenariosMenu();
          showImportNotice("Loaded scenario: " + preset.title + " (" + items.length + " wallets).");
        });
        wrap.appendChild(itemBtn);
      });
    } catch (_e) {}
  }

  /* ── Interactive SVG Bubble & Edge Relationship Network ────────────────── */
  function computeBubbleLayout(wallets, edges, clusterMap, width, height) {
    const n = wallets.length;
    const nodes = wallets.map(function (w, i) {
      const clSize = (clusterMap.get(w.target_id) || { size: 1 }).size;
      const angle = (2 * Math.PI * i) / Math.max(1, n) - Math.PI / 2;
      const rad = Math.min(width, height) * (n <= 4 ? 0.28 : 0.34);
      return {
        id: w.target_id,
        x: width / 2 + rad * Math.cos(angle),
        y: height / 2 + rad * Math.sin(angle),
        vx: 0,
        vy: 0,
        r: clSize > 1 ? 35 : 30,
        isClustered: clSize > 1,
      };
    });

    const byId = new Map();
    nodes.forEach(function (nd) { byId.set(nd.id, nd); });

    const padX = 74;
    const padY = 64;
    const strongEdges = edges.filter(function (e) { return e.strong; });
    const maxIters = n > 60 ? 55 : n > 25 ? 95 : 160;

    for (let iter = 0; iter < maxIters; iter += 1) {
      const cooling = 1 - iter / (maxIters + 10);

      // Pairwise repulsion between every pair of bubbles
      for (let i = 0; i < n; i += 1) {
        for (let j = i + 1; j < n; j += 1) {
          const a = nodes[i];
          const b = nodes[j];
          let dx = b.x - a.x;
          let dy = b.y - a.y;
          let dist = Math.hypot(dx, dy);
          if (dist < 0.01) {
            dx = (i + 1) * 0.5;
            dy = (j + 1) * 0.5;
            dist = Math.hypot(dx, dy);
          }
          const minSep = 135;
          const force = dist < minSep ? (minSep - dist) * 0.24 : 3800 / (dist * dist);
          const ux = dx / dist;
          const uy = dy / dist;
          a.vx -= ux * force;
          a.vy -= uy * force;
          b.vx += ux * force;
          b.vy += uy * force;
        }
      }

      // Spring attraction along strong related edges
      strongEdges.forEach(function (edge) {
        const a = byId.get(edge.a);
        const b = byId.get(edge.b);
        if (!a || !b) return;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.max(1, Math.hypot(dx, dy));
        const desired = 152;
        const pull = (dist - desired) * 0.085;
        const ux = dx / dist;
        const uy = dy / dist;
        a.vx += ux * pull;
        a.vy += uy * pull;
        b.vx -= ux * pull;
        b.vy -= uy * pull;
      });

      // Gentle pull toward center + clamp within viewBox
      nodes.forEach(function (nd) {
        nd.vx += (width / 2 - nd.x) * 0.016;
        nd.vy += (height / 2 - nd.y) * 0.016;
        nd.x += nd.vx * cooling;
        nd.y += nd.vy * cooling;
        nd.vx *= 0.45;
        nd.vy *= 0.45;
        nd.x = Math.max(padX, Math.min(width - padX, nd.x));
        nd.y = Math.max(padY, Math.min(height - padY, nd.y));
      });
    }
    return nodes;
  }

  function renderBubbleGraph(parentContainer, rep, labelMap, saByTarget, caByIndex, threshold, onOpenPairEvidence) {
    const wallets = rep.wallets || [];
    const pairs = rep.pairs || [];
    const clusters = rep.clusters || [];

    const card = el("div", "card");
    const toolbar = el("div", "graph-toolbar");
    const leftHead = el("div");
    leftHead.appendChild(el("h2", "section-title", "Wallet Relationship Network"));

    const legend = el("div", "graph-legend");
    [
      { cls: "legend-dot-solid", txt: "Clustered wallet" },
      { cls: "legend-dot-open", txt: "Singleton" },
      { cls: "legend-line-solid", txt: "Related edge (>=" + threshold + ")" },
      { cls: "legend-line-dashed", txt: "Weak edge (45-" + threshold + ")" },
    ].forEach(function (item) {
      const sp = el("span", "legend-item");
      sp.appendChild(el("span", item.cls));
      sp.appendChild(document.createTextNode(item.txt));
      legend.appendChild(sp);
    });
    leftHead.appendChild(legend);
    leftHead.appendChild(el("div", "status-note", "Click any bubble or edge to inspect details \u00b7 Drag smoothly to arrange."));
    toolbar.appendChild(leftHead);

    const ctrls = el("div", "graph-controls");
    const weakLabel = el("label", "toggle-label");
    weakLabel.style.fontSize = "0.8rem";
    const weakChk = el("input");
    weakChk.type = "checkbox";
    weakLabel.appendChild(weakChk);
    weakLabel.appendChild(el("span", "", "Show weak edges"));
    ctrls.appendChild(weakLabel);

    const resetBtn = el("button", "btn-secondary", "Reset Layout");
    resetBtn.type = "button";
    ctrls.appendChild(resetBtn);
    toolbar.appendChild(ctrls);
    card.appendChild(toolbar);

    const clusterMap = new Map();
    clusters.forEach(function (cl, idx) {
      cl.forEach(function (addr) {
        clusterMap.set(addr, { index: idx + 1, size: cl.length, members: cl });
      });
    });

    const edges = [];
    pairs.forEach(function (p, idx) {
      const sc = Number(p.overall_score || 0);
      const isStrong = p.verdict !== "Insufficient / No Link Evidence" && sc >= threshold;
      const isWeak = !isStrong && sc >= 45.0;
      if (isStrong || isWeak) {
        edges.push({
          idx: idx,
          a: p.wallet_a,
          b: p.wallet_b,
          score: sc,
          strong: isStrong,
          pair: p,
        });
      }
    });

    const layoutGrid = el("div", "graph-layout inspector-closed");
    const canvasWrap = el("div", "graph-canvas-wrap");
    const inspector = el("div", "inspector-panel hidden");

    let vbW = 860;
    let vbH = 450;
    const svg = svgEl("svg", {
      viewBox: "0 0 " + vbW + " " + vbH,
      class: "graph-svg",
      role: "img",
      "aria-label": "Interactive Bitcoin Miner Wallet Relationship Graph",
    });

    const defs = svgEl("defs");
    const pat = svgEl("pattern", { id: "graphDotGrid", width: 20, height: 20, patternUnits: "userSpaceOnUse" });
    pat.appendChild(svgEl("circle", { cx: 2, cy: 2, r: 1, fill: "var(--graph-dot)" }));
    defs.appendChild(pat);
    svg.appendChild(defs);
    const bgRect = svgEl("rect", { width: vbW, height: vbH, fill: "url(#graphDotGrid)" });
    svg.appendChild(bgRect);

    const edgeLayer = svgEl("g", { class: "graph-edges" });
    const nodeLayer = svgEl("g", { class: "graph-nodes" });
    svg.appendChild(edgeLayer);
    svg.appendChild(nodeLayer);
    canvasWrap.appendChild(svg);

    layoutGrid.appendChild(canvasWrap);
    layoutGrid.appendChild(inspector);
    card.appendChild(layoutGrid);
    parentContainer.appendChild(card);

    let nodes = computeBubbleLayout(wallets, edges, clusterMap, vbW, vbH);
    const nodeById = new Map();
    nodes.forEach(function (nd) {
      nd.vx = 0;
      nd.vy = 0;
      nd.renderX = nd.x;
      nd.renderY = nd.y;
      nodeById.set(nd.id, nd);
    });

    const walletById = new Map();
    wallets.forEach(function (w) { walletById.set(w.target_id, w); });

    let selectedBubbleId = null;
    let selectedEdgeIdx = null;

    const edgeVisuals = [];
    const nodeVisuals = new Map();

    function computeClusterStats(members) {
      const mSet = new Set(members || []);
      let pairCount = 0;
      let scoreSum = 0;
      let maxScore = 0;
      pairs.forEach(function (p) {
        if (mSet.has(p.wallet_a) && mSet.has(p.wallet_b)) {
          const sc = Number(p.overall_score || 0);
          pairCount += 1;
          scoreSum += sc;
          if (sc > maxScore) maxScore = sc;
        }
      });
      let totalBlocks = 0;
      let totalTxs = 0;
      (members || []).forEach(function (mAddr) {
        const mw = walletById.get(mAddr);
        if (!mw) return;
        totalBlocks += (mw.mined_blocks || []).length;
        totalTxs += Number(mw.total_tx_count || (mw.txs || []).length || 0);
      });
      return {
        pairCount: pairCount,
        avgScore: pairCount ? scoreSum / pairCount : null,
        maxScore: pairCount ? maxScore : null,
        totalBlocks: totalBlocks,
        totalTxs: totalTxs,
      };
    }

    function closeInspector() {
      selectedBubbleId = null;
      selectedEdgeIdx = null;
      refreshSelectionRings();
      clearNode(inspector);
      inspector.classList.add("hidden");
      layoutGrid.classList.add("inspector-closed");
      scheduleCanvasSync(true);
    }

    function makeInspectorCloseBtn() {
      const btn = el("button", "inspector-close-btn", "\u00d7");
      btn.type = "button";
      btn.setAttribute("aria-label", "Close details");
      btn.title = "Close details";
      btn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        closeInspector();
      });
      return btn;
    }

    function showBubbleInspector(addr) {
      selectedBubbleId = addr;
      selectedEdgeIdx = null;
      refreshSelectionRings();

      const w = walletById.get(addr);
      if (!w) return;
      const sa = saByTarget.get(addr) || {};
      const clInfo = clusterMap.get(addr) || { index: 1, size: 1, members: [addr] };
      const clusterMembers = clInfo.members && clInfo.members.length ? clInfo.members : [addr];
      const customLbl = labelMap[addr] || "";

      layoutGrid.classList.remove("inspector-closed");
      inspector.classList.remove("hidden");
      clearNode(inspector);
      const headRow = el("div", "cluster-head");
      headRow.appendChild(el("strong", "", customLbl || shortAddr(addr, 18)));
      const headActions = el("div", "inspector-header-actions");
      headActions.appendChild(
        el(
          "span",
          clInfo.size > 1 ? "pill pill-solid" : "pill pill-muted",
          clInfo.size > 1 ? "Cluster " + clInfo.index + " \u00b7 " + clInfo.size + " wallets" : "Singleton"
        )
      );
      headActions.appendChild(makeInspectorCloseBtn());
      headRow.appendChild(headActions);
      inspector.appendChild(headRow);

      const chip = el("div", "addr-chip", addr);
      chip.appendChild(makeCopyBtn(addr));
      inspector.appendChild(chip);

      /* Cluster Details & Sibling Switcher */
      const clStats = computeClusterStats(clusterMembers);
      const clBox = el("div", "inspector-section-box");
      const clHead = el("div", "cluster-head");
      clHead.style.marginBottom = "2px";
      clHead.appendChild(el("strong", "", clInfo.size > 1 ? "Cluster " + clInfo.index + " Details" : "Singleton Cluster"));
      clHead.appendChild(el("span", "status-note", clStats.totalBlocks + " blk(s) \u00b7 " + clStats.totalTxs + " txs"));
      clBox.appendChild(clHead);

      if (clStats.pairCount > 0 && clStats.avgScore !== null) {
        const coh = el("div", "status-note");
        coh.textContent =
          "Intra-cluster linkage (" + clStats.pairCount + " pair" + (clStats.pairCount > 1 ? "s" : "") + "): Avg " +
          clStats.avgScore.toFixed(1) + " \u00b7 Max " + clStats.maxScore.toFixed(1) + "/100";
        clBox.appendChild(coh);
      }

      const memWrap = el("div", "inspector-cluster-members");
      clusterMembers.forEach(function (mAddr) {
        const mLbl = labelMap[mAddr] || shortAddr(mAddr, 13);
        const mBtn = el(
          "button",
          "inspector-member-btn" + (mAddr === addr ? " is-current" : ""),
          mLbl
        );
        mBtn.type = "button";
        mBtn.title = mAddr;
        mBtn.addEventListener("click", function () {
          showBubbleInspector(mAddr);
        });
        memWrap.appendChild(mBtn);
      });
      clBox.appendChild(memWrap);
      inspector.appendChild(clBox);

      /* Arkham Entity Intelligence Profile & Hyperlink */
      const ca = caByIndex ? caByIndex.get(clInfo.index) : null;
      const directAttr = w.entity_attribution ? [w.entity_attribution] : [];
      const clusterAttrs = ca && ca.attributions ? ca.attributions : [];
      const combinedAttrs = dedupEntityAttributions(directAttr.concat(clusterAttrs));
      const directKey = w.entity_attribution
        ? String(w.entity_attribution.entity_id || w.entity_attribution.entity_name || "").trim().toLowerCase()
        : null;

      const arkCard = el("div", "arkham-entity-card");
      const arkHead = el("div", "cluster-head");
      arkHead.style.marginBottom = "0";
      arkHead.appendChild(el("strong", "", "Arkham Entity Profile"));
      arkHead.appendChild(
        el("span", combinedAttrs.length ? "pill pill-solid" : "pill pill-muted", combinedAttrs.length ? "Linked" : "Unlabeled")
      );
      arkCard.appendChild(arkHead);

      if (combinedAttrs.length) {
        combinedAttrs.forEach(function (attr) {
          const aKey = String(attr.entity_id || attr.entity_name || "").trim().toLowerCase();
          const isDirect = Boolean(directKey && aKey === directKey);
          const nameLine = el("div");
          nameLine.style.fontSize = "0.86rem";
          nameLine.style.fontWeight = "600";
          const labelPart = attr.address_label ? " \u2014 " + attr.address_label : "";
          const typePart = attr.entity_type ? " (" + attr.entity_type + ")" : "";
          nameLine.textContent = attr.entity_name + labelPart + typePart;
          arkCard.appendChild(nameLine);

          const srcNote = el("div", "status-note");
          srcNote.textContent = isDirect
            ? "Direct match on wallet " + shortAddr(attr.source_wallet || addr, 16)
            : "Linked via Cluster " + clInfo.index + " (source: " + shortAddr(attr.source_wallet || "", 16) + ")";
          arkCard.appendChild(srcNote);

          const entUrl = buildArkhamEntityUrl(attr);
          if (entUrl) {
            const link = el("a", "arkham-profile-link", "Open " + attr.entity_name + " on Arkham \u2197");
            link.href = entUrl;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            arkCard.appendChild(link);
          }
        });
        if (ca && ca.conflict) {
          arkCard.appendChild(el("div", "status-note", "Note: Multiple distinct entity names appear in this cluster."));
        }
      } else {
        arkCard.appendChild(el("div", "status-note", "No Arkham entity linked to this wallet or cluster."));
      }

      const addrUrl = buildArkhamAddressUrl(addr, w);
      if (addrUrl) {
        const addrLink = el("a", "arkham-secondary-link", "View address on Arkham Explorer \u2197");
        addrLink.href = addrUrl;
        addrLink.target = "_blank";
        addrLink.rel = "noopener noreferrer";
        arkCard.appendChild(addrLink);
      }
      inspector.appendChild(arkCard);

      const heights = (w.mined_blocks || []).map(function (b) { return b.height; });
      const blkStr = heights.length
        ? heights.length + " (#" + Math.min.apply(null, heights) + (heights.length > 1 ? "..#" + Math.max.apply(null, heights) : "") + ")"
        : "0 mined";
      const pools = Array.from(
        new Set(
          (w.mined_blocks || [])
            .map(function (b) { return b.coinbase && b.coinbase.detected_pool ? b.coinbase.detected_pool : null; })
            .filter(Boolean)
        )
      );

      const kvRows = [
        { k: "Patoshi Score", v: sa.satoshi_score !== null && sa.satoshi_score !== undefined ? Number(sa.satoshi_score).toFixed(1) + "/100" : "N/A" },
        { k: "Classification", v: sa.classification || "-" },
        { k: "Mined Blocks", v: blkStr },
        { k: "Fetched / Total Txs", v: (w.txs || []).length + " / " + (w.total_tx_count || 0) },
        { k: "Coinbase Status", v: sa.coinbase_spend_status || "-" },
      ];
      if (pools.length) {
        kvRows.push({ k: "Coinbase Pool", v: pools.join(", ") });
      }
      kvRows.forEach(function (kv) {
        const r = el("div", "inspector-kv");
        r.appendChild(el("span", "inspector-k", kv.k));
        r.appendChild(el("span", "inspector-v", kv.v));
        inspector.appendChild(r);
      });

      const relEdges = edges.filter(function (e) {
        return (e.a === addr || e.b === addr) && (e.strong || weakChk.checked);
      });
      inspector.appendChild(el("div", "field-label", "Connected Edges (" + relEdges.length + ")"));
      if (!relEdges.length) {
        inspector.appendChild(el("div", "status-note", "No links above the current display threshold."));
      } else {
        const lst = el("div", "inspector-link-list");
        relEdges.forEach(function (e) {
          const other = e.a === addr ? e.b : e.a;
          const otherLbl = labelMap[other] || shortAddr(other, 16);
          const btn = el("button", "inspector-link-btn");
          btn.type = "button";
          btn.appendChild(el("span", "", otherLbl));
          btn.appendChild(makeScorePill(e.score, e.score.toFixed(1)));
          btn.addEventListener("click", function () {
            showEdgeInspector(e);
          });
          lst.appendChild(btn);
        });
        inspector.appendChild(lst);
      }
      scheduleCanvasSync(true);
    }

    function showEdgeInspector(edge) {
      selectedBubbleId = null;
      selectedEdgeIdx = edge.idx;
      refreshSelectionRings();

      const p = edge.pair;
      layoutGrid.classList.remove("inspector-closed");
      inspector.classList.remove("hidden");
      clearNode(inspector);
      const head = el("div", "cluster-head");
      head.appendChild(el("strong", "", "Pairwise Relationship"));
      const edgeActions = el("div", "inspector-header-actions");
      edgeActions.appendChild(makeScorePill(p.overall_score, p.overall_score.toFixed(1) + "/100"));
      edgeActions.appendChild(makeInspectorCloseBtn());
      head.appendChild(edgeActions);
      inspector.appendChild(head);

      const nameA = labelMap[p.wallet_a] || shortAddr(p.wallet_a, 16);
      const nameB = labelMap[p.wallet_b] || shortAddr(p.wallet_b, 16);
      inspector.appendChild(el("div", "addr-chip", nameA + "  \u2194  " + nameB));

      [
        { k: "Verdict", v: p.verdict + " (" + p.confidence + ")" },
        { k: "Miner Fingerprint", v: p.miner_score !== null && p.miner_score !== undefined ? p.miner_score.toFixed(1) + "/100" : "N/A" },
        { k: "On-Chain Graph", v: p.onchain_score !== null && p.onchain_score !== undefined ? p.onchain_score.toFixed(1) + "/100" : "N/A" },
      ].forEach(function (kv) {
        const r = el("div", "inspector-kv");
        r.appendChild(el("span", "inspector-k", kv.k));
        r.appendChild(el("span", "inspector-v", kv.v));
        inspector.appendChild(r);
      });

      const activeSigs = (p.signals || []).filter(function (s) { return s.score !== null && s.score !== undefined; });
      activeSigs.sort(function (a, b) { return (b.score * b.weight) - (a.score * a.weight); });
      if (activeSigs.length) {
        inspector.appendChild(el("div", "field-label", "Top Active Signals"));
        const lst = el("div", "inspector-link-list");
        activeSigs.slice(0, 4).forEach(function (sig) {
          const item = el("div", "card-subtle");
          item.style.padding = "8px 10px";
          const row = el("div", "cluster-head");
          row.style.marginBottom = "3px";
          row.appendChild(el("strong", "", sig.name));
          row.appendChild(makeScorePill(sig.score, sig.score.toFixed(1)));
          item.appendChild(row);
          item.appendChild(el("div", "status-note", sig.summary || ""));
          lst.appendChild(item);
        });
        inspector.appendChild(lst);
      }

      const jumpBtn = el("button", "btn-primary", "View Full 18-Signal Table \u2193");
      jumpBtn.type = "button";
      jumpBtn.style.marginTop = "6px";
      jumpBtn.addEventListener("click", function () {
        if (onOpenPairEvidence) {
          onOpenPairEvidence("pair-card-" + edge.idx);
        }
      });
      inspector.appendChild(jumpBtn);
      scheduleCanvasSync(true);
    }

    function refreshSelectionRings() {
      const selCluster = selectedBubbleId ? (clusterMap.get(selectedBubbleId) || { index: -1 }).index : -1;
      nodeVisuals.forEach(function (nv, id) {
        const isSel = id === selectedBubbleId;
        const myCluster = (clusterMap.get(id) || { index: -2 }).index;
        const isSibling = Boolean(selectedBubbleId && !isSel && selCluster > 0 && myCluster === selCluster && (clusterMap.get(id) || { size: 1 }).size > 1);
        nv.ring.setAttribute("stroke-opacity", isSel ? "0.92" : isSibling ? "0.42" : nv.nd.isClustered ? "0.14" : "0");
        nv.ring.setAttribute("stroke-width", isSel ? "2.8" : isSibling ? "2.0" : "2");
      });
      edgeVisuals.forEach(function (ev) {
        const isSel = ev.edge.idx === selectedEdgeIdx;
        ev.line.setAttribute("stroke-width", isSel ? "4.6" : ev.baseWidth);
        if (ev.edge.strong) {
          ev.line.setAttribute("stroke", "var(--ink)");
        }
        ev.badgeRect.setAttribute("stroke-width", isSel ? "2.2" : "1.2");
      });
    }

    function updateEdgePositions() {
      const showWeak = weakChk.checked;
      edgeVisuals.forEach(function (ev) {
        const visible = ev.edge.strong || showWeak;
        ev.group.style.display = visible ? "" : "none";
        if (!visible) return;
        const a = nodeById.get(ev.edge.a);
        const b = nodeById.get(ev.edge.b);
        if (!a || !b) return;
        ev.line.setAttribute("x1", a.x.toFixed(1));
        ev.line.setAttribute("y1", a.y.toFixed(1));
        ev.line.setAttribute("x2", b.x.toFixed(1));
        ev.line.setAttribute("y2", b.y.toFixed(1));
        const mx = (a.x + b.x) / 2;
        const my = (a.y + b.y) / 2;
        ev.badgeGroup.setAttribute("transform", "translate(" + mx.toFixed(1) + "," + my.toFixed(1) + ")");
      });
    }

    /* Build SVG Edges */
    edges.forEach(function (edge) {
      const g = svgEl("g", { class: "graph-edge-group" });
      const baseWidth = edge.strong
        ? (2.0 + Math.max(0, edge.score - threshold) / 18).toFixed(2)
        : "1.4";
      const lineAttrs = {
        x1: 0,
        y1: 0,
        x2: 0,
        y2: 0,
        stroke: edge.strong ? "var(--ink)" : "var(--graph-edge-weak)",
        "stroke-width": baseWidth,
      };
      if (!edge.strong) lineAttrs["stroke-dasharray"] = "5 4";
      const line = svgEl("line", lineAttrs);

      const badgeGroup = svgEl("g");
      const badgeRect = svgEl("rect", {
        x: -20,
        y: -10,
        width: 40,
        height: 20,
        rx: 10,
        fill: "var(--bg)",
        stroke: edge.strong ? "var(--ink)" : "var(--graph-edge-weak)",
        "stroke-width": "1.2",
      });
      const badgeTxt = svgEl(
        "text",
        {
          x: 0,
          y: 3.5,
          "text-anchor": "middle",
          "font-family": "monospace",
          "font-size": "10",
          "font-weight": "700",
          fill: edge.strong ? "var(--ink)" : "var(--graph-sub-ink)",
        },
        edge.score.toFixed(1)
      );
      badgeGroup.appendChild(badgeRect);
      badgeGroup.appendChild(badgeTxt);

      g.appendChild(line);
      g.appendChild(badgeGroup);
      g.addEventListener("click", function (ev) {
        ev.stopPropagation();
        showEdgeInspector(edge);
      });
      edgeLayer.appendChild(g);

      edgeVisuals.push({
        edge: edge,
        group: g,
        line: line,
        badgeGroup: badgeGroup,
        badgeRect: badgeRect,
        baseWidth: baseWidth,
      });
    });

    /* Smooth rAF Physics, Grab-Offset Drag & Elastic Neighbor Separation */
    function clientToSvgWithCtm(clientX, clientY, invCtm) {
      if (!invCtm) return { x: vbW / 2, y: vbH / 2 };
      const pt = svg.createSVGPoint();
      pt.x = clientX;
      pt.y = clientY;
      const res = pt.matrixTransform(invCtm);
      return { x: res.x, y: res.y };
    }

    const strongAdjacency = new Map();
    nodes.forEach(function (n) { strongAdjacency.set(n.id, []); });
    edges.forEach(function (e) {
      if (!e.strong) return;
      if (strongAdjacency.has(e.a)) strongAdjacency.get(e.a).push(e.b);
      if (strongAdjacency.has(e.b)) strongAdjacency.get(e.b).push(e.a);
    });

    let dragState = null;
    let animRafId = null;
    let resetTargets = null;
    let lastFrameMs = 0;

    function clampNode(nd) {
      nd.x = Math.max(nd.r + 12, Math.min(vbW - nd.r - 12, nd.x));
      nd.y = Math.max(nd.r + 12, Math.min(vbH - nd.r - 28, nd.y));
    }

    function stepPhysics(now) {
      if (!svg.isConnected) {
        animRafId = null;
        return;
      }
      const dt = lastFrameMs ? Math.min(2.0, Math.max(0.25, (now - lastFrameMs) / 16.67)) : 1.0;
      lastFrameMs = now;

      let maxSpeed = 0;
      if (resetTargets) {
        const lerp = 1 - Math.pow(0.76, dt);
        let anyLeft = false;
        nodes.forEach(function (nd) {
          const tgt = resetTargets.get(nd.id);
          if (!tgt) return;
          const dx = tgt.x - nd.x;
          const dy = tgt.y - nd.y;
          if (Math.hypot(dx, dy) > 0.35) {
            nd.x += dx * lerp;
            nd.y += dy * lerp;
            anyLeft = true;
          } else {
            nd.x = tgt.x;
            nd.y = tgt.y;
          }
          nd.vx = 0;
          nd.vy = 0;
        });
        if (!anyLeft) {
          resetTargets = null;
        }
      } else {
        const draggedNode = dragState ? dragState.nd : null;
        if (dragState && draggedNode) {
          const prevX = draggedNode.x;
          const prevY = draggedNode.y;
          const follow = 1 - Math.pow(0.35, dt);
          draggedNode.x += (dragState.targetX - draggedNode.x) * follow;
          draggedNode.y += (dragState.targetY - draggedNode.y) * follow;
          clampNode(draggedNode);
          dragState.velX = (draggedNode.x - prevX) / dt;
          dragState.velY = (draggedNode.y - prevY) / dt;
          draggedNode.vx = 0;
          draggedNode.vy = 0;

          /* Gently pull strongly linked neighbors along like elastic springs */
          const nbrIds = strongAdjacency.get(draggedNode.id) || [];
          nbrIds.forEach(function (nid) {
            const nbr = nodeById.get(nid);
            if (!nbr) return;
            const dx = draggedNode.x - nbr.x;
            const dy = draggedNode.y - nbr.y;
            const dist = Math.hypot(dx, dy) || 1;
            const restDist = draggedNode.r + nbr.r + 86;
            if (dist > restDist) {
              const pull = Math.min(1.6, (dist - restDist) * 0.014) * dt;
              nbr.vx += (dx / dist) * pull;
              nbr.vy += (dy / dist) * pull;
            }
          });
        }

        const damp = Math.pow(0.84, dt);
        nodes.forEach(function (nd) {
          if (nd === draggedNode) return;
          nd.x += nd.vx * dt;
          nd.y += nd.vy * dt;
          nd.vx *= damp;
          nd.vy *= damp;
          if (Math.abs(nd.vx) < 0.03) nd.vx = 0;
          if (Math.abs(nd.vy) < 0.03) nd.vy = 0;
          clampNode(nd);
          maxSpeed = Math.max(maxSpeed, Math.hypot(nd.vx, nd.vy));
        });

        /* Soft overlap separation while dragging or settling */
        if (dragState || maxSpeed > 0.1) {
          for (let i = 0; i < nodes.length; i += 1) {
            for (let j = i + 1; j < nodes.length; j += 1) {
              const a = nodes[i];
              const b = nodes[j];
              const dx = b.x - a.x;
              const dy = b.y - a.y;
              const dist = Math.hypot(dx, dy) || 0.01;
              const minSep = a.r + b.r + 20;
              if (dist < minSep) {
                const overlap = (minSep - dist) * 0.22;
                const nx = dx / dist;
                const ny = dy / dist;
                if (a === draggedNode) {
                  b.x += nx * overlap;
                  b.y += ny * overlap;
                  b.vx += nx * overlap * 0.25;
                  b.vy += ny * overlap * 0.25;
                  clampNode(b);
                } else if (b === draggedNode) {
                  a.x -= nx * overlap;
                  a.y -= ny * overlap;
                  a.vx -= nx * overlap * 0.25;
                  a.vy -= ny * overlap * 0.25;
                  clampNode(a);
                } else {
                  a.x -= nx * overlap * 0.5;
                  a.y -= ny * overlap * 0.5;
                  b.x += nx * overlap * 0.5;
                  b.y += ny * overlap * 0.5;
                  clampNode(a);
                  clampNode(b);
                }
              }
            }
          }
        }
      }

      let anyTransformChanged = false;
      nodes.forEach(function (nd) {
        if (Math.abs(nd.x - nd.renderX) > 0.03 || Math.abs(nd.y - nd.renderY) > 0.03) {
          nd.renderX = nd.x;
          nd.renderY = nd.y;
          const nv = nodeVisuals.get(nd.id);
          if (nv) {
            nv.group.setAttribute("transform", "translate(" + nd.x.toFixed(1) + "," + nd.y.toFixed(1) + ")");
          }
          anyTransformChanged = true;
        }
      });

      if (anyTransformChanged) {
        updateEdgePositions();
      }

      if (dragState || resetTargets || maxSpeed > 0.08) {
        animRafId = window.requestAnimationFrame(stepPhysics);
      } else {
        animRafId = null;
        lastFrameMs = 0;
      }
    }

    function ensureAnimLoop() {
      if (animRafId !== null) return;
      lastFrameMs = 0;
      animRafId = window.requestAnimationFrame(stepPhysics);
    }

    const INITIAL_CANVAS_H = 450;
    let canvasSyncInitialized = false;
    let syncRafPending = false;
    let syncShouldAnimate = false;

    function syncCanvasBounds(animateNodes) {
      if (!svg.isConnected) return;
      const isClosed = inspector.classList.contains("hidden");
      const rect = canvasWrap.getBoundingClientRect();
      const nextW = Math.max(320, Math.round(rect.width || vbW));
      const nextH = isClosed
        ? INITIAL_CANVAS_H
        : Math.max(INITIAL_CANVAS_H, Math.round(rect.height || INITIAL_CANVAS_H));
      if (Math.abs(nextW - vbW) < 2 && Math.abs(nextH - vbH) < 2) {
        return;
      }

      const oldW = vbW;
      const oldH = vbH;
      vbW = nextW;
      vbH = nextH;
      svg.setAttribute("viewBox", "0 0 " + vbW + " " + vbH);
      bgRect.setAttribute("width", String(vbW));
      bgRect.setAttribute("height", String(vbH));
      if (dragState) {
        dragState.invCtm = null;
      }

      const remapped = new Map();
      nodes.forEach(function (nd) {
        const src = resetTargets && resetTargets.get(nd.id) ? resetTargets.get(nd.id) : nd;
        const padX = nd.r + 22;
        const padY = nd.r + 30;
        const oldSpanX = Math.max(1, oldW - 2 * padX);
        const oldSpanY = Math.max(1, oldH - 2 * padY);
        const newSpanX = Math.max(1, vbW - 2 * padX);
        const newSpanY = Math.max(1, vbH - 2 * padY);
        const relX = (src.x - padX) / oldSpanX;
        const relY = (src.y - padY) / oldSpanY;
        let nx = padX + relX * newSpanX;
        let ny = padY + relY * newSpanY;
        nx = Math.max(nd.r + 12, Math.min(vbW - nd.r - 12, nx));
        ny = Math.max(nd.r + 12, Math.min(vbH - nd.r - 28, ny));
        remapped.set(nd.id, { x: nx, y: ny });
      });

      if (animateNodes && !dragState) {
        resetTargets = remapped;
        ensureAnimLoop();
      } else if (!dragState) {
        nodes.forEach(function (nd) {
          const pos = remapped.get(nd.id);
          if (!pos) return;
          nd.x = pos.x;
          nd.y = pos.y;
          nd.renderX = pos.x;
          nd.renderY = pos.y;
          const nv = nodeVisuals.get(nd.id);
          if (nv) {
            nv.group.setAttribute("transform", "translate(" + pos.x.toFixed(1) + "," + pos.y.toFixed(1) + ")");
          }
        });
        updateEdgePositions();
      }
    }

    function scheduleCanvasSync(animateNodes) {
      syncShouldAnimate = syncShouldAnimate || Boolean(animateNodes);
      if (syncRafPending) return;
      syncRafPending = true;
      window.requestAnimationFrame(function () {
        syncRafPending = false;
        const anim = canvasSyncInitialized ? syncShouldAnimate : false;
        syncShouldAnimate = false;
        syncCanvasBounds(anim);
        canvasSyncInitialized = true;
      });
    }

    /* Build Draggable SVG Bubbles */
    nodes.forEach(function (nd) {
      const g = svgEl("g", {
        class: "bubble-node",
        transform: "translate(" + nd.x.toFixed(1) + "," + nd.y.toFixed(1) + ")",
      });

      const ring = svgEl("circle", {
        cx: 0,
        cy: 0,
        r: nd.r + 6,
        fill: "none",
        stroke: "var(--ink)",
        "stroke-opacity": nd.isClustered ? "0.14" : "0",
        "stroke-width": "2",
      });

      const circle = svgEl("circle", {
        class: "bubble-main-circle",
        cx: 0,
        cy: 0,
        r: nd.r,
        fill: nd.isClustered ? "var(--ink)" : "var(--bg)",
        stroke: "var(--ink)",
        "stroke-width": nd.isClustered ? "1.5" : "2.2",
      });

      const customLbl = labelMap[nd.id] || "";
      const innerLabel = customLbl
        ? (customLbl.length > 13 ? customLbl.slice(0, 12) + ".." : customLbl)
        : shortAddr(nd.id, 11);

      const insideText = svgEl(
        "text",
        {
          x: 0,
          y: 3.5,
          "text-anchor": "middle",
          "font-family": customLbl ? "sans-serif" : "monospace",
          "font-size": customLbl ? "9.5" : "9",
          "font-weight": "700",
          fill: nd.isClustered ? "var(--bg)" : "var(--ink)",
        },
        innerLabel
      );

      const w = walletById.get(nd.id) || {};
      const sa = saByTarget.get(nd.id) || {};
      let subCaption = shortAddr(nd.id, 14);
      if (w.entity_attribution && w.entity_attribution.entity_name) {
        subCaption = w.entity_attribution.entity_name + " (Arkham)";
      } else if (sa.satoshi_score !== null && sa.satoshi_score !== undefined && Number(sa.satoshi_score) >= 70) {
        subCaption = "Patoshi " + Number(sa.satoshi_score).toFixed(0);
      } else if (!customLbl) {
        const cl = clusterMap.get(nd.id);
        subCaption = cl && cl.size > 1 ? "Cluster " + cl.index : "Singleton";
      }

      const subText = svgEl(
        "text",
        {
          x: 0,
          y: nd.r + 18,
          "text-anchor": "middle",
          "font-family": "sans-serif",
          "font-size": "10",
          "font-weight": "500",
          fill: "var(--graph-sub-ink)",
        },
        subCaption
      );

      g.appendChild(ring);
      g.appendChild(circle);
      g.appendChild(insideText);
      g.appendChild(subText);

      g.addEventListener("pointerdown", function (ev) {
        if (ev.pointerType === "mouse" && ev.button !== 0) return;
        ev.stopPropagation();
        ev.preventDefault();
        const ctm = svg.getScreenCTM();
        const invCtm = ctm ? ctm.inverse() : null;
        const pos = invCtm ? clientToSvgWithCtm(ev.clientX, ev.clientY, invCtm) : { x: nd.x, y: nd.y };
        nd.vx = 0;
        nd.vy = 0;
        resetTargets = null;
        dragState = {
          nd: nd,
          group: g,
          pointerId: ev.pointerId,
          invCtm: invCtm,
          grabOffset: { x: nd.x - pos.x, y: nd.y - pos.y },
          targetX: nd.x,
          targetY: nd.y,
          startClientX: ev.clientX,
          startClientY: ev.clientY,
          movedDist: 0,
          velX: 0,
          velY: 0,
        };
        nodeLayer.appendChild(g);
        g.classList.add("is-dragging");
        if (g.setPointerCapture) {
          try { g.setPointerCapture(ev.pointerId); } catch (_e) {}
        }
        ensureAnimLoop();
      });

      g.addEventListener("pointermove", function (ev) {
        if (!dragState || dragState.nd !== nd) return;
        dragState.movedDist = Math.max(
          dragState.movedDist,
          Math.hypot(ev.clientX - dragState.startClientX, ev.clientY - dragState.startClientY)
        );
        const inv = dragState.invCtm || (svg.getScreenCTM() ? svg.getScreenCTM().inverse() : null);
        const pos = clientToSvgWithCtm(ev.clientX, ev.clientY, inv);
        dragState.targetX = Math.max(nd.r + 12, Math.min(vbW - nd.r - 12, pos.x + dragState.grabOffset.x));
        dragState.targetY = Math.max(nd.r + 12, Math.min(vbH - nd.r - 28, pos.y + dragState.grabOffset.y));
      });

      function finishBubbleDrag(ev) {
        if (!dragState || dragState.nd !== nd) return;
        g.classList.remove("is-dragging");
        if (g.releasePointerCapture) {
          try { g.releasePointerCapture(ev.pointerId); } catch (_e) {}
        }
        nd.vx = Math.max(-14, Math.min(14, dragState.velX * 0.55));
        nd.vy = Math.max(-14, Math.min(14, dragState.velY * 0.55));
        const wasClick = ev.type === "pointerup" && dragState.movedDist < 6;
        dragState = null;
        if (wasClick) {
          nd.vx = 0;
          nd.vy = 0;
          showBubbleInspector(nd.id);
        }
        ensureAnimLoop();
      }

      g.addEventListener("pointerup", finishBubbleDrag);
      g.addEventListener("pointercancel", finishBubbleDrag);
      g.addEventListener("click", function (ev) {
        ev.stopPropagation();
      });

      nodeLayer.appendChild(g);
      nodeVisuals.set(nd.id, { nd: nd, group: g, ring: ring });
    });

    svg.addEventListener("click", function () {
      if (!inspector.classList.contains("hidden")) {
        closeInspector();
      }
    });

    function onGraphKeyDown(ev) {
      if (!svg.isConnected) {
        document.removeEventListener("keydown", onGraphKeyDown);
        return;
      }
      const modal = document.getElementById("analyze-progress-modal");
      if (ev.key === "Escape" && !inspector.classList.contains("hidden") && (!modal || modal.classList.contains("hidden"))) {
        closeInspector();
      }
    }
    document.addEventListener("keydown", onGraphKeyDown);

    weakChk.addEventListener("change", function () {
      updateEdgePositions();
      if (selectedBubbleId) showBubbleInspector(selectedBubbleId);
    });

    resetBtn.addEventListener("click", function () {
      const freshNodes = computeBubbleLayout(wallets, edges, clusterMap, vbW, vbH);
      resetTargets = new Map();
      freshNodes.forEach(function (fresh) {
        resetTargets.set(fresh.id, { x: fresh.x, y: fresh.y });
      });
      ensureAnimLoop();
    });

    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver(function () {
        if (!svg.isConnected) {
          ro.disconnect();
          return;
        }
        scheduleCanvasSync(canvasSyncInitialized);
      });
      ro.observe(canvasWrap);
    }

    updateEdgePositions();
    scheduleCanvasSync(false);
  }

  /* ── Render Full Forensic Report ───────────────────────────────────────── */
  function renderCompareReport(payload, labelMap, threshold) {
    const container = document.getElementById("compare-results");
    clearNode(container);
    container.classList.remove("hidden");

    const rep = payload.report;
    const reportId = payload.report_id;
    const sigExps = payload.signal_explanations || {};
    const wallets = rep.wallets || [];
    const pairs = rep.pairs || [];
    const clusters = rep.clusters || [];
    const assessments = rep.satoshi_assessments || [];
    const clusterAttrs = rep.cluster_attributions || [];
    const caByIndex = new Map();
    clusterAttrs.forEach(function (ca) {
      caByIndex.set(ca.cluster_index, ca);
    });
    const saByTarget = new Map();
    assessments.forEach(function (sa) {
      saByTarget.set(sa.target_id, sa);
    });

    /* Interactive Bubble & Edge Network Graph FIRST */
    let openMoreDetailsCategory = function () {};
    renderBubbleGraph(
      container,
      rep,
      labelMap || {},
      saByTarget,
      caByIndex,
      threshold,
      function (pairCardId) {
        openMoreDetailsCategory("evidence", pairCardId);
      }
    );

    const topScore = pairs.length
      ? Math.max.apply(null, pairs.map(function (p) { return Number(p.overall_score || 0); })).toFixed(1)
      : "0.0";
    const matchedEntities = wallets.filter(function (w) { return Boolean(w.entity_attribution); }).length;

    /* Export Bar & KPI Strip */
    const expCard = el("div", "card");
    const expBar = el("div", "export-bar");
    const metaDiv = el("div");
    metaDiv.appendChild(el("h2", "section-title", "Forensic Summary & Exports"));
    metaDiv.appendChild(el("div", "status-note", "Generated " + rep.generated_at));
    expBar.appendChild(metaDiv);

    const expActions = el("div", "export-actions");
    [
      { fmt: "pdf", label: "Download PDF" },
      { fmt: "html", label: "Download HTML" },
      { fmt: "json", label: "Download JSON" },
    ].forEach(function (btnInfo) {
      const a = el("a", "btn-secondary", btnInfo.label);
      a.href = "/api/export/" + encodeURIComponent(reportId) + "?format=" + btnInfo.fmt;
      a.setAttribute("download", "");
      expActions.appendChild(a);
    });
    expBar.appendChild(expActions);
    expCard.appendChild(expBar);

    if (payload.arkham_status && payload.arkham_status.status === "skipped_no_api_key") {
      expCard.appendChild(el("div", "alert-box", "Arkham lookup skipped: no API key provided and ARKHAM_API_KEY is not set."));
    } else if (payload.arkham_status && payload.arkham_status.errors && payload.arkham_status.errors.length) {
      expCard.appendChild(el("div", "alert-box", "Arkham API notice: " + payload.arkham_status.errors.join("; ")));
    }

    const kpiGrid = el("div", "kpi-grid");
    [
      { lbl: "Wallets Analyzed", val: String(wallets.length) },
      { lbl: "Clusters Found", val: String(clusters.length) },
      { lbl: "Top Pair Score", val: topScore + "/100" },
      { lbl: "Arkham Matches", val: String(matchedEntities) },
    ].forEach(function (k) {
      const tile = el("div", "kpi-tile");
      tile.appendChild(el("div", "kpi-label", k.lbl));
      tile.appendChild(el("div", "kpi-value", k.val));
      kpiGrid.appendChild(tile);
    });
    expCard.appendChild(kpiGrid);
    container.appendChild(expCard);

    /* Clusters */
    const clCard = el("div", "card");
    clCard.appendChild(el("h2", "section-title", "Detected Wallet Clusters"));
    clCard.appendChild(el("p", "section-desc", "Connected components meeting the correlation score threshold, with explicit OSINT source-wallet provenance when enabled."));
    clusters.forEach(function (cl, idx) {
      const cIdx = idx + 1;
      const box = el("div", "cluster-item");
      const head = el("div", "cluster-head");
      const kindLbl = cl.length > 1 ? "Cluster " + cIdx : "Singleton " + cIdx;
      head.appendChild(el("strong", "", kindLbl));
      head.appendChild(el("span", cl.length > 1 ? "pill pill-solid" : "pill pill-muted", cl.length + " wallet(s)"));
      box.appendChild(head);

      const list = el("div", "addr-list");
      cl.forEach(function (addr) {
        const lbl = (labelMap || {})[addr];
        const chipText = lbl ? lbl + " (" + shortAddr(addr, 16) + ")" : addr;
        const chip = el("span", "addr-chip", chipText);
        chip.title = addr;
        chip.appendChild(makeCopyBtn(addr));
        list.appendChild(chip);
      });
      box.appendChild(list);

      const ca = caByIndex.get(cIdx);
      const caTxt = formatClusterAttribution(ca);
      if (caTxt) {
        const line = el("div", "entity-line");
        line.appendChild(el("strong", "", "Entity (OSINT): "));
        line.appendChild(document.createTextNode(caTxt));
        dedupEntityAttributions(ca.attributions).forEach(function (attr) {
          const url = buildArkhamEntityUrl(attr);
          if (url) {
            line.appendChild(document.createTextNode(" "));
            const link = el("a", "arkham-profile-link", "View " + attr.entity_name + " on Arkham \u2197");
            link.href = url;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            line.appendChild(link);
          }
        });
        box.appendChild(line);
      }
      clCard.appendChild(box);
    });
    container.appendChild(clCard);

    /* Categorized "More Details" Collapsible Drawer */
    const moreDetails = el("details", "card more-details-card");
    moreDetails.id = "more-details-drawer";

    const moreSummary = el("summary", "more-details-summary");
    const sumLeft = el("div", "more-details-summary-left");
    sumLeft.appendChild(el("h2", "section-title", "More Details"));
    sumLeft.appendChild(
      el("div", "status-note", "Explore Wallet Inventory, Pairwise Correlation Matrix, and full 18-Signal Forensic Evidence by category.")
    );
    moreSummary.appendChild(sumLeft);

    const sumRight = el("div", "more-details-summary-right");
    sumRight.appendChild(el("span", "pill pill-muted", wallets.length + " wallets \u00b7 " + pairs.length + " pairs"));
    sumRight.appendChild(el("span", "more-details-chevron", "\u25be"));
    moreSummary.appendChild(sumRight);
    moreDetails.appendChild(moreSummary);

    const moreBody = el("div", "more-details-body");
    const catBar = el("div", "details-category-bar");
    catBar.setAttribute("role", "tablist");
    catBar.setAttribute("aria-label", "Forensic detail categories");

    const catDefs = [
      { key: "inventory", label: "Wallet Inventory", count: String(wallets.length) },
      { key: "matrix", label: "Correlation Matrix", count: wallets.length + "x" + wallets.length },
      { key: "evidence", label: "18-Signal Evidence", count: String(pairs.length) },
    ];
    const catBtns = new Map();
    catDefs.forEach(function (cDef, cIdx) {
      const cBtn = el("button", "details-cat-btn" + (cIdx === 0 ? " active" : ""));
      cBtn.type = "button";
      cBtn.setAttribute("role", "tab");
      cBtn.setAttribute("data-detail-cat", cDef.key);
      cBtn.setAttribute("aria-selected", cIdx === 0 ? "true" : "false");
      cBtn.appendChild(el("span", "", cDef.label));
      cBtn.appendChild(el("span", "details-cat-count", cDef.count));
      catBtns.set(cDef.key, cBtn);
      catBar.appendChild(cBtn);
    });
    moreBody.appendChild(catBar);

    const invPanel = el("div", "details-cat-panel");
    invPanel.id = "details-panel-inventory";
    const matPanel = el("div", "details-cat-panel hidden");
    matPanel.id = "details-panel-matrix";
    const evPanel = el("div", "details-cat-panel hidden");
    evPanel.id = "details-panel-evidence";

    const panelByCat = {
      inventory: invPanel,
      matrix: matPanel,
      evidence: evPanel,
    };

    /* 1) Wallet Inventory & Satoshi / Patoshi Attribution */
    invPanel.appendChild(el("h3", "section-title", "Wallet Inventory & Satoshi / Patoshi Attribution"));
    const invWrap = el("div", "table-wrap");
    const invTbl = el("table");
    const thead = el("thead");
    const htr = el("tr");
    ["Target", "Entity (OSINT)", "Blocks", "Fetched / Total Txs", "Patoshi Score", "Classification", "Spend Status"].forEach(function (col) {
      htr.appendChild(el("th", "", col));
    });
    thead.appendChild(htr);
    invTbl.appendChild(thead);

    const tbody = el("tbody");
    wallets.forEach(function (w) {
      const sa = saByTarget.get(w.target_id) || {};
      const tr = el("tr");

      const tdAddr = el("td");
      const userLbl = (labelMap || {})[w.target_id];
      if (userLbl) {
        tdAddr.appendChild(el("strong", "", userLbl));
        tdAddr.appendChild(el("div"));
      }
      tdAddr.appendChild(el("code", "", shortAddr(w.target_id, 22)));
      tdAddr.appendChild(makeCopyBtn(w.target_id));
      tr.appendChild(tdAddr);

      const tdEnt = el("td");
      const entTxt = formatEntityAttribution(w.entity_attribution);
      if (entTxt) {
        tdEnt.appendChild(el("div", "", entTxt));
        const entUrl = buildArkhamEntityUrl(w.entity_attribution);
        if (entUrl) {
          const eLink = el("a", "arkham-profile-link", "View on Arkham \u2197");
          eLink.href = entUrl;
          eLink.target = "_blank";
          eLink.rel = "noopener noreferrer";
          tdEnt.appendChild(eLink);
        }
      } else {
        tdEnt.textContent = "-";
      }
      tr.appendChild(tdEnt);

      const heights = (w.mined_blocks || []).map(function (b) { return b.height; });
      const blkTxt = heights.length
        ? heights.length + " (#" + Math.min.apply(null, heights) + (heights.length > 1 ? "..#" + Math.max.apply(null, heights) : "") + ")"
        : "0";
      tr.appendChild(el("td", "", blkTxt));

      tr.appendChild(el("td", "", (w.txs || []).length + " / " + (w.total_tx_count || 0)));

      const tdPat = el("td");
      tdPat.appendChild(makeScorePill(sa.satoshi_score));
      tr.appendChild(tdPat);

      tr.appendChild(el("td", "", sa.classification || "-"));
      tr.appendChild(el("td", "", sa.coinbase_spend_status || "-"));
      tbody.appendChild(tr);
    });
    invTbl.appendChild(tbody);
    invWrap.appendChild(invTbl);
    invPanel.appendChild(invWrap);

    /* 2) Monochrome Pairwise Correlation Matrix */
    const pairScoreMap = new Map();
    const pairCardIdMap = new Map();
    pairs.forEach(function (p, i) {
      pairScoreMap.set(p.wallet_a + "::" + p.wallet_b, p.overall_score);
      pairScoreMap.set(p.wallet_b + "::" + p.wallet_a, p.overall_score);
      pairCardIdMap.set(p.wallet_a + "::" + p.wallet_b, "pair-card-" + i);
      pairCardIdMap.set(p.wallet_b + "::" + p.wallet_a, "pair-card-" + i);
    });

    matPanel.appendChild(el("h3", "section-title", "Pairwise Correlation Matrix"));
    matPanel.appendChild(el("p", "section-desc", "Click any cell to jump directly to its full 18-signal forensic evidence breakdown."));
    if (wallets.length >= 2) {
      const matWrap = el("div", "table-wrap");
      const matTbl = el("table", "matrix");

      const mHead = el("thead");
      const mHr = el("tr");
      mHr.appendChild(el("th", "", "Target"));
      wallets.forEach(function (w) {
        const lbl = (labelMap || {})[w.target_id] || shortAddr(w.target_id, 12);
        mHr.appendChild(el("th", "", lbl));
      });
      mHead.appendChild(mHr);
      matTbl.appendChild(mHead);

      const mBody = el("tbody");
      wallets.forEach(function (wa) {
        const r = el("tr");
        const rowLbl = (labelMap || {})[wa.target_id] || shortAddr(wa.target_id, 14);
        r.appendChild(el("th", "", rowLbl));
        wallets.forEach(function (wb) {
          if (wa.target_id === wb.target_id) {
            r.appendChild(el("td", "diag", "100"));
          } else {
            const sc = Number(pairScoreMap.get(wa.target_id + "::" + wb.target_id) || 0);
            const td = el("td", "matrix-cell", sc.toFixed(1));
            td.setAttribute("data-score", sc.toFixed(1));
            applyMatrixCellTheme(td, sc, document.documentElement.classList.contains("dark"));
            td.addEventListener("click", function () {
              const targetId = pairCardIdMap.get(wa.target_id + "::" + wb.target_id);
              openMoreDetailsCategory("evidence", targetId);
            });
            r.appendChild(td);
          }
        });
        mBody.appendChild(r);
      });
      matTbl.appendChild(mBody);
      matWrap.appendChild(matTbl);
      matPanel.appendChild(matWrap);
    }

    /* 3) Detailed Pairwise Forensic Evidence (18 Signals) + Verdict Filter */
    evPanel.appendChild(el("h3", "section-title", "Pairwise Forensic Evidence (18 Signals)"));
    let applyEvidenceFilter = function () {};
    const pairCards = [];

    if (pairs.length > 4) {
      const fBar = el("div", "evidence-filter-bar");
      fBar.appendChild(el("span", "status-note", "Filter pairs by score threshold (" + threshold + "):"));
      const fPills = el("div", "evidence-filter-pills");
      const linkedCount = pairs.filter(function (p) { return Number(p.overall_score || 0) >= threshold; }).length;
      const belowCount = pairs.length - linkedCount;
      const filterDefs = [
        { key: "all", label: "All (" + pairs.length + ")" },
        { key: "linked", label: "Linked (" + linkedCount + ")" },
        { key: "below", label: "Below Threshold (" + belowCount + ")" },
      ];
      const filterBtns = new Map();
      applyEvidenceFilter = function (mode) {
        filterBtns.forEach(function (fb, fk) {
          fb.classList.toggle("active", fk === mode);
        });
        pairCards.forEach(function (entry) {
          const show =
            mode === "all" ||
            (mode === "linked" && entry.score >= threshold) ||
            (mode === "below" && entry.score < threshold);
          entry.node.classList.toggle("hidden", !show);
        });
      };
      filterDefs.forEach(function (fDef, fIdx) {
        const fb = el("button", "evidence-filter-btn" + (fIdx === 0 ? " active" : ""), fDef.label);
        fb.type = "button";
        fb.addEventListener("click", function () {
          applyEvidenceFilter(fDef.key);
        });
        filterBtns.set(fDef.key, fb);
        fPills.appendChild(fb);
      });
      fBar.appendChild(fPills);
      evPanel.appendChild(fBar);
    }

    pairs.forEach(function (p, idx) {
      const det = el("details", "pair-card");
      det.id = "pair-card-" + idx;
      if (idx === 0) det.open = true;

      const sum = el("summary");
      const nameA = (labelMap || {})[p.wallet_a] ? (labelMap || {})[p.wallet_a] + " (" + shortAddr(p.wallet_a, 13) + ")" : shortAddr(p.wallet_a, 18);
      const nameB = (labelMap || {})[p.wallet_b] ? (labelMap || {})[p.wallet_b] + " (" + shortAddr(p.wallet_b, 13) + ")" : shortAddr(p.wallet_b, 18);
      sum.appendChild(el("span", "", nameA + "  \u2194  " + nameB));
      sum.appendChild(makeScorePill(p.overall_score, p.overall_score.toFixed(1) + "/100 \u2022 " + p.verdict + " (" + p.confidence + ")"));
      det.appendChild(sum);

      const body = el("div", "pair-body");
      const sub = el("div", "subscore-strip");
      sub.appendChild(el("span", "", "Miner Fingerprint: " + (p.miner_score !== null && p.miner_score !== undefined ? p.miner_score.toFixed(1) + "/100" : "N/A")));
      sub.appendChild(el("span", "", "On-Chain Graph: " + (p.onchain_score !== null && p.onchain_score !== undefined ? p.onchain_score.toFixed(1) + "/100" : "N/A")));
      body.appendChild(sub);

      const tblWrap = el("div", "table-wrap");
      const tbl = el("table");
      const th = el("thead");
      const thr = el("tr");
      ["Signal", "Score", "Wt", "Explanation & Evidence"].forEach(function (c) { thr.appendChild(el("th", "", c)); });
      th.appendChild(thr);
      tbl.appendChild(th);

      const tb = el("tbody");
      (p.signals || []).forEach(function (sig) {
        const tr = el("tr");
        tr.appendChild(el("td", "", sig.name));

        const tdSc = el("td");
        if (sig.score !== null && sig.score !== undefined) {
          const track = el("span", "bar-track");
          const fill = el("span", "bar-fill");
          fill.style.width = Math.max(0, Math.min(100, sig.score)) + "%";
          track.appendChild(fill);
          tdSc.appendChild(track);
          tdSc.appendChild(document.createTextNode(sig.score.toFixed(1)));
        } else {
          tdSc.appendChild(el("span", "status-note", "N/A"));
        }
        tr.appendChild(tdSc);

        tr.appendChild(el("td", "", Number(sig.weight || 0).toFixed(2)));

        const tdDesc = el("td");
        tdDesc.appendChild(el("div", "", sig.summary || ""));
        if (sigExps[sig.name]) {
          tdDesc.appendChild(el("div", "hint", sigExps[sig.name]));
        }
        tr.appendChild(tdDesc);
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      tblWrap.appendChild(tbl);
      body.appendChild(tblWrap);

      if (p.caveats && p.caveats.length) {
        const ul = el("ul", "caveat-list");
        p.caveats.forEach(function (cav) {
          ul.appendChild(el("li", "", cav));
        });
        body.appendChild(ul);
      }
      det.appendChild(body);
      pairCards.push({ node: det, score: Number(p.overall_score || 0) });
      evPanel.appendChild(det);
    });

    openMoreDetailsCategory = function (catKey, targetCardId) {
      moreDetails.open = true;
      Object.keys(panelByCat).forEach(function (k) {
        const active = k === catKey;
        panelByCat[k].classList.toggle("hidden", !active);
        const btnNode = catBtns.get(k);
        if (btnNode) {
          btnNode.classList.toggle("active", active);
          btnNode.setAttribute("aria-selected", active ? "true" : "false");
        }
      });
      if (targetCardId) {
        applyEvidenceFilter("all");
        const targetNode = document.getElementById(targetCardId);
        if (targetNode) {
          targetNode.open = true;
          targetNode.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      }
    };

    catBtns.forEach(function (cBtn, cKey) {
      cBtn.addEventListener("click", function () {
        openMoreDetailsCategory(cKey, null);
      });
    });

    moreBody.appendChild(invPanel);
    moreBody.appendChild(matPanel);
    moreBody.appendChild(evPanel);
    moreDetails.appendChild(moreBody);
    container.appendChild(moreDetails);
  }

  /* ── Render Single Inspect Report ──────────────────────────────────────── */
  function renderInspectReport(payload) {
    const container = document.getElementById("inspect-results");
    clearNode(container);
    container.classList.remove("hidden");

    const prof = payload.profile;
    const sa = payload.satoshi_assessment;
    const checkExps = payload.patoshi_check_explanations || {};
    const inspectId = payload.inspect_id;

    const topCard = el("div", "card");
    const bar = el("div", "export-bar");
    const titleBox = el("div");
    titleBox.appendChild(el("h2", "section-title", "Target Inspection: " + prof.target_id));
    titleBox.appendChild(el("div", "status-note", "Type: " + prof.address_type + " | Total Txs: " + prof.total_tx_count));
    bar.appendChild(titleBox);

    const actions = el("div", "export-actions");
    [
      { fmt: "pdf", label: "Download PDF" },
      { fmt: "json", label: "Download JSON" },
    ].forEach(function (b) {
      const a = el("a", "btn-secondary", b.label);
      a.href = "/api/export/" + encodeURIComponent(inspectId) + "?format=" + b.fmt;
      a.setAttribute("download", "");
      actions.appendChild(a);
    });
    bar.appendChild(actions);
    topCard.appendChild(bar);

    if (prof.entity_attribution) {
      const entLine = el("div", "alert-box");
      entLine.appendChild(el("strong", "", "Entity (OSINT): "));
      entLine.appendChild(document.createTextNode(formatEntityAttribution(prof.entity_attribution)));
      topCard.appendChild(entLine);
    }

    const kpiGrid = el("div", "kpi-grid");
    [
      { lbl: "Patoshi Score", val: sa.satoshi_score !== null && sa.satoshi_score !== undefined ? Number(sa.satoshi_score).toFixed(1) + "/100" : "N/A" },
      { lbl: "Classification", val: sa.classification },
      { lbl: "Patoshi LSB %", val: sa.patoshi_lsb_rate !== null && sa.patoshi_lsb_rate !== undefined ? (sa.patoshi_lsb_rate * 100).toFixed(1) + "%" : "n/a" },
      { lbl: "Coinbase Status", val: sa.coinbase_spend_status },
    ].forEach(function (k) {
      const tile = el("div", "kpi-tile");
      tile.appendChild(el("div", "kpi-label", k.lbl));
      tile.appendChild(el("div", "kpi-value", k.val));
      tile.style.wordBreak = "break-word";
      if (String(k.val).length > 14) tile.querySelector(".kpi-value").style.fontSize = "1.05rem";
      kpiGrid.appendChild(tile);
    });
    topCard.appendChild(kpiGrid);
    container.appendChild(topCard);

    const chkCard = el("div", "card");
    chkCard.appendChild(el("h2", "section-title", "Patoshi & Hardware Check Breakdown"));
    const wrap = el("div", "table-wrap");
    const tbl = el("table");
    const th = el("thead");
    const htr = el("tr");
    ["Check", "Status", "Finding"].forEach(function (c) { htr.appendChild(el("th", "", c)); });
    th.appendChild(htr);
    tbl.appendChild(th);

    const tb = el("tbody");
    (sa.checks || []).forEach(function (chk) {
      const tr = el("tr");
      tr.appendChild(el("td", "", chk.name));
      const flag = chk.passed === true ? "PASS" : chk.passed === false ? "FAIL" : "INFO";
      const tdFlag = el("td");
      tdFlag.appendChild(el("span", chk.passed === true ? "pill pill-solid" : chk.passed === false ? "pill pill-outline" : "pill pill-muted", flag));
      tr.appendChild(tdFlag);

      const tdDet = el("td");
      tdDet.appendChild(el("div", "", chk.detail));
      if (checkExps[chk.name]) tdDet.appendChild(el("div", "hint", checkExps[chk.name]));
      tr.appendChild(tdDet);
      tb.appendChild(tr);
    });
    tbl.appendChild(tb);
    wrap.appendChild(tbl);
    chkCard.appendChild(wrap);

    if (sa.caveats && sa.caveats.length) {
      const ul = el("ul", "caveat-list");
      sa.caveats.forEach(function (c) { ul.appendChild(el("li", "", c)); });
      chkCard.appendChild(ul);
    }
    container.appendChild(chkCard);

    if (prof.mined_blocks && prof.mined_blocks.length) {
      const blkCard = el("div", "card");
      blkCard.appendChild(el("h2", "section-title", "Sampled Mined Blocks (" + prof.mined_blocks.length + ")"));
      const bWrap = el("div", "table-wrap");
      const bTbl = el("table");
      const bTh = el("thead");
      const bHr = el("tr");
      ["Height", "Timestamp", "Nonce Hex", "LSB", "ExtraNonce", "Payout"].forEach(function (c) { bHr.appendChild(el("th", "", c)); });
      bTh.appendChild(bHr);
      bTbl.appendChild(bTh);

      const bTb = el("tbody");
      prof.mined_blocks.forEach(function (b) {
        const r = el("tr");
        r.appendChild(el("td", "", String(b.height)));
        r.appendChild(el("td", "", fmtTs(b.timestamp)));
        r.appendChild(el("td", "", "0x" + Number(b.nonce >>> 0).toString(16).padStart(8, "0")));
        r.appendChild(el("td", "", String(b.nonce & 255)));
        const cb = b.coinbase || {};
        r.appendChild(el("td", "", cb.extra_nonce_int !== null && cb.extra_nonce_int !== undefined ? String(cb.extra_nonce_int) : (cb.extra_nonce_hex || "-")));
        r.appendChild(el("td", "", (b.payout_addresses || []).join(", ") || "-"));
        bTb.appendChild(r);
      });
      bTbl.appendChild(bTb);
      bWrap.appendChild(bTbl);
      blkCard.appendChild(bWrap);
      container.appendChild(blkCard);
    }
  }

  /* ── Analysis Progress Popup Modal Controller ──────────────────────────── */
  let progressElapsedTimer = null;
  let progressStartMs = 0;
  let progressEtaEndMs = 0;
  let progressOvertime = false;
  let progressCompleted = false;
  let displayedProgressPct = 0;
  let activeCancelHandler = null;

  function sleepMs(ms) {
    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });
  }

  function estimateAnalysisSeconds(body, totalWallets, totalPairs) {
    const perWallet =
      (body && body.deep ? 3.5 : 1.8) +
      ((Number((body && body.neighbor_window) || 0) / 25) * 0.9) +
      (Math.max(0, Number((body && body.trace_hops) || 1) - 1) * 1.4) +
      (body && body.use_arkham ? 0.8 : 0);
    const pairTime = totalPairs * (body && body.deep ? 0.12 : 0.05);
    return Math.max(6, Math.round(totalWallets * perWallet + pairTime));
  }

  function formatRemainingTime(seconds) {
    const s = Math.max(1, Math.ceil(seconds));
    if (s < 60) return "~" + s + "s";
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return "~" + m + "m " + (rem < 10 ? "0" : "") + rem + "s";
  }

  function applyStepStates(stage, status) {
    const stepList = document.querySelectorAll("#analyze-progress-steps .progress-step");
    const stepWallets = document.getElementById("progress-step-wallets");
    const stepPairs = document.getElementById("progress-step-pairs");
    const stepFinal = document.getElementById("progress-step-final");
    const isCompleted = status === "completed" || stage === "completed";

    const states = {
      fetching: isCompleted || stage === "arkham" || stage === "scoring" || stage === "finalizing" ? "done" : "active",
      scoring: isCompleted || stage === "finalizing" ? "done" : (stage === "arkham" || stage === "scoring" ? "active" : "pending"),
      finalizing: isCompleted ? "done" : (stage === "finalizing" ? "active" : "pending"),
    };

    stepList.forEach(function (node, idx) {
      const key = node.getAttribute("data-step");
      const mode = states[key] || "pending";
      node.classList.toggle("is-done", mode === "done");
      node.classList.toggle("is-active", mode === "active");
      const badge = node.querySelector(".progress-step-badge");
      if (badge) {
        badge.textContent = mode === "done" ? "\u2713" : String(idx + 1);
      }
    });

    if (stepFinal) {
      stepFinal.textContent = isCompleted ? "Done" : (stage === "finalizing" ? "Building" : "Pending");
    }
    return { stepWallets: stepWallets, stepPairs: stepPairs };
  }

  function openAnalysisProgressModal(totalWallets, totalPairs, estimatedSec, onCancel) {
    if (progressElapsedTimer) {
      clearInterval(progressElapsedTimer);
      progressElapsedTimer = null;
    }
    const modal = document.getElementById("analyze-progress-modal");
    const dot = document.getElementById("analyze-progress-dot");
    const pctEl = document.getElementById("analyze-progress-pct");
    const track = document.getElementById("analyze-progress-track");
    const fill = document.getElementById("analyze-progress-fill");
    const stageEl = document.getElementById("analyze-progress-stage");
    const detailEl = document.getElementById("analyze-progress-detail");
    const elapsedEl = document.getElementById("analyze-progress-elapsed");
    const etaEl = document.getElementById("analyze-progress-eta");
    const cancelBtn = document.getElementById("analyze-progress-cancel");
    const stepWallets = document.getElementById("progress-step-wallets");
    const stepPairs = document.getElementById("progress-step-pairs");

    displayedProgressPct = 2;
    progressStartMs = Date.now();
    progressEtaEndMs = progressStartMs + Math.max(5, Number(estimatedSec || 10)) * 1000;
    progressOvertime = false;
    progressCompleted = false;
    activeCancelHandler = onCancel;

    dot.classList.remove("done");
    fill.classList.remove("is-complete");
    pctEl.textContent = "2%";
    track.setAttribute("aria-valuenow", "2");
    fill.style.width = "2%";
    stageEl.textContent = "Preparing forensic pipeline...";
    detailEl.textContent = "Initializing " + totalWallets + " wallet(s)...";
    elapsedEl.textContent = "Elapsed: 0.0s";
    if (etaEl) {
      etaEl.classList.remove("is-overtime");
      etaEl.textContent = "Est. remaining: " + formatRemainingTime(estimatedSec || 10);
    }
    stepWallets.textContent = "0/" + totalWallets;
    stepPairs.textContent = "0/" + totalPairs;
    applyStepStates("initializing", "running");

    cancelBtn.disabled = false;
    cancelBtn.textContent = "Cancel";
    cancelBtn.onclick = function () {
      if (activeCancelHandler) {
        activeCancelHandler();
      }
    };

    document.body.style.overflow = "hidden";
    modal.classList.remove("hidden");

    progressElapsedTimer = setInterval(function () {
      const nowMs = Date.now();
      const secs = ((nowMs - progressStartMs) / 1000).toFixed(1);
      elapsedEl.textContent = "Elapsed: " + secs + "s";
      if (!progressCompleted && etaEl) {
        const remSec = (progressEtaEndMs - nowMs) / 1000;
        if (remSec > 0 && !progressOvertime) {
          etaEl.classList.remove("is-overtime");
          etaEl.textContent = "Est. remaining: " + formatRemainingTime(remSec);
        } else {
          progressOvertime = true;
          etaEl.classList.add("is-overtime");
          etaEl.textContent = "It's taking longer than expected, please be patient.";
        }
      }
    }, 200);
  }

  function updateAnalysisProgressModal(snap) {
    if (!snap) return;
    const pctEl = document.getElementById("analyze-progress-pct");
    const track = document.getElementById("analyze-progress-track");
    const fill = document.getElementById("analyze-progress-fill");
    const dot = document.getElementById("analyze-progress-dot");
    const stageEl = document.getElementById("analyze-progress-stage");
    const detailEl = document.getElementById("analyze-progress-detail");
    const etaEl = document.getElementById("analyze-progress-eta");
    const stepWallets = document.getElementById("progress-step-wallets");
    const stepPairs = document.getElementById("progress-step-pairs");

    const nextPct = Math.max(0, Math.min(100, Number(snap.progress || 0)));
    displayedProgressPct = Math.max(displayedProgressPct, nextPct);

    pctEl.textContent = displayedProgressPct + "%";
    track.setAttribute("aria-valuenow", String(displayedProgressPct));
    fill.style.width = displayedProgressPct + "%";

    if (snap.stage_label) stageEl.textContent = snap.stage_label;
    if (snap.detail) detailEl.textContent = snap.detail;
    if (snap.wallets_total !== undefined && snap.wallets_total !== null) {
      stepWallets.textContent = Number(snap.wallets_done || 0) + "/" + Number(snap.wallets_total);
    }
    if (snap.pairs_total !== undefined && snap.pairs_total !== null) {
      stepPairs.textContent = Number(snap.pairs_done || 0) + "/" + Number(snap.pairs_total);
    }

    const st = String(snap.status || "running");
    const stage = String(snap.stage || "initializing");
    applyStepStates(stage, st);

    if (displayedProgressPct >= 100 || st === "completed") {
      progressCompleted = true;
      fill.classList.add("is-complete");
      dot.classList.add("done");
      if (etaEl) {
        etaEl.classList.remove("is-overtime");
        etaEl.textContent = "Completed";
      }
    } else if (!progressOvertime && !progressCompleted && displayedProgressPct >= 20 && displayedProgressPct < 98) {
      const nowMs = Date.now();
      const elapsedSec = Math.max(0.5, (nowMs - progressStartMs) / 1000);
      const obsRemSec = (elapsedSec * (100 - displayedProgressPct)) / displayedProgressPct;
      const obsEndMs = nowMs + obsRemSec * 1000;
      if (obsEndMs < progressEtaEndMs) {
        progressEtaEndMs = obsEndMs;
      }
    }
  }

  function closeAnalysisProgressModal() {
    if (progressElapsedTimer) {
      clearInterval(progressElapsedTimer);
      progressElapsedTimer = null;
    }
    progressOvertime = false;
    progressCompleted = false;
    activeCancelHandler = null;
    const cancelBtn = document.getElementById("analyze-progress-cancel");
    if (cancelBtn) cancelBtn.onclick = null;
    document.body.style.overflow = "";
    const modal = document.getElementById("analyze-progress-modal");
    if (modal) modal.classList.add("hidden");
  }

  /* ── Start Analyzing Action ────────────────────────────────────────────── */
  document.getElementById("compare-run").addEventListener("click", async function () {
    hideError("compare-error");
    const collected = collectTargetsAndLabels();
    const targets = collected.targets;
    const labelMap = collected.labelMap;

    if (targets.length < 2) {
      showError("compare-error", "Please enter at least 2 valid Bitcoin addresses or block:<height> targets.");
      return;
    }

    const btn = document.getElementById("compare-run");
    const status = document.getElementById("compare-status");
    const threshold = Number(document.getElementById("compare-threshold").value || 65);
    const totalPairs = (targets.length * (targets.length - 1)) / 2;

    const body = {
      targets: targets,
      deep: document.getElementById("compare-deep").checked,
      trace_hops: Number(document.getElementById("compare-hops").value || 1),
      neighbor_window: Number(document.getElementById("compare-neighbor-window").value || 0),
      max_blocks: Number(document.getElementById("compare-max-blocks").value || 10),
      max_txs: Number(document.getElementById("compare-max-txs").value || 250),
      threshold: threshold,
      use_arkham: document.getElementById("compare-arkham").checked,
      arkham_api_key: document.getElementById("compare-arkham-key").value || null,
      esplora_url: document.getElementById("compare-esplora").value || null,
      electrum_url: document.getElementById("compare-electrum").value || null,
      rpc_url: document.getElementById("compare-rpc").value || null,
      era_index: document.getElementById("compare-era-index").value || null,
    };

    let jobId = null;
    let cancelRequested = false;
    let cancelInFlight = false;
    let fallbackTimer = null;
    const estSeconds = estimateAnalysisSeconds(body, targets.length, totalPairs);

    openAnalysisProgressModal(targets.length, totalPairs, estSeconds, async function () {
      if (cancelInFlight) return;
      cancelInFlight = true;
      cancelRequested = true;
      const cancelBtn = document.getElementById("analyze-progress-cancel");
      const stageEl = document.getElementById("analyze-progress-stage");
      cancelBtn.disabled = true;
      cancelBtn.textContent = "Cancelling...";
      stageEl.textContent = "Cancelling analysis...";
      if (jobId) {
        try {
          await apiJson("/api/analyze/cancel/" + encodeURIComponent(jobId), { method: "POST" });
        } catch (_e) {}
      }
    });

    setButtonLoading(btn, status, true, "Start Analyzing", "Analyzing wallets...");
    try {
      let startSnap = null;
      let useFallbackSync = false;
      try {
        startSnap = await apiJson("/api/analyze/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
      } catch (startErr) {
        if (startErr && startErr.status === 404) {
          useFallbackSync = true;
        } else {
          throw startErr;
        }
      }

      if (useFallbackSync) {
        const estMs = Math.max(5000, estSeconds * 1000);
        const fallbackStartMs = Date.now();
        const pushFallbackTick = function () {
          const elapsedMs = Date.now() - fallbackStartMs;
          const frac = elapsedMs / estMs;
          let estPct = 4;
          if (frac <= 0.34) {
            estPct = Math.round(4 + (frac / 0.34) * 34);
          } else if (frac <= 1.0) {
            estPct = Math.round(38 + ((frac - 0.34) / 0.66) * 54);
          } else {
            const overrun = frac - 1.0;
            estPct = Math.round(92 + 3 * (1 - Math.exp(-overrun * 1.4)));
          }
          estPct = Math.max(4, Math.min(95, estPct));
          const fakeStage = estPct < 38 ? "fetching" : "scoring";
          updateAnalysisProgressModal({
            progress: estPct,
            status: "running",
            stage: fakeStage,
            stage_label: fakeStage === "fetching" ? "Fetching wallet blockchain data" : "Running 18 forensic checks",
            detail: frac > 1.0
              ? "Running deep forensic evaluation across " + totalPairs + " pair(s)..."
              : "Processing " + targets.length + " wallet(s)...",
            wallets_done: fakeStage === "fetching" ? Math.min(targets.length, Math.max(0, Math.floor(((estPct - 4) / 34) * targets.length))) : targets.length,
            wallets_total: targets.length,
            pairs_done: fakeStage === "scoring" ? Math.min(totalPairs, Math.max(0, Math.floor(((estPct - 38) / 54) * totalPairs))) : 0,
            pairs_total: totalPairs,
          });
        };
        pushFallbackTick();
        fallbackTimer = setInterval(pushFallbackTick, 300);

        const syncRes = await apiJson("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        clearInterval(fallbackTimer);
        fallbackTimer = null;

        if (!cancelRequested) {
          updateAnalysisProgressModal({
            progress: 100,
            status: "completed",
            stage: "completed",
            stage_label: "Analysis complete",
            detail: "Rendering forensic report...",
            wallets_done: targets.length,
            wallets_total: targets.length,
            pairs_done: totalPairs,
            pairs_total: totalPairs,
          });
          await sleepMs(240);
          closeAnalysisProgressModal();
          renderCompareReport(syncRes, labelMap, threshold);
          const resBox = document.getElementById("compare-results");
          if (resBox && resBox.scrollIntoView) {
            resBox.scrollIntoView({ behavior: "smooth", block: "start" });
          }
        }
      } else {
        jobId = startSnap.job_id;
        updateAnalysisProgressModal(startSnap);

        if (cancelRequested && jobId) {
          try {
            await apiJson("/api/analyze/cancel/" + encodeURIComponent(jobId), { method: "POST" });
          } catch (_e) {}
        }

        while (!cancelRequested) {
          await sleepMs(250);
          if (cancelRequested) break;
          const snap = await apiJson("/api/analyze/status/" + encodeURIComponent(jobId));
          updateAnalysisProgressModal(snap);
          if (snap.status === "completed") {
            updateAnalysisProgressModal({
              progress: 100,
              status: "completed",
              stage: "completed",
              stage_label: "Analysis complete",
              detail: "Rendering forensic report...",
              wallets_done: targets.length,
              wallets_total: targets.length,
              pairs_done: totalPairs,
              pairs_total: totalPairs,
            });
            await sleepMs(240);
            closeAnalysisProgressModal();
            renderCompareReport(snap.result, labelMap, threshold);
            const resBox = document.getElementById("compare-results");
            if (resBox && resBox.scrollIntoView) {
              resBox.scrollIntoView({ behavior: "smooth", block: "start" });
            }
            break;
          }
          if (snap.status === "cancelled") {
            cancelRequested = true;
            break;
          }
          if (snap.status === "failed") {
            throw new Error(snap.error || snap.detail || "Analysis failed.");
          }
        }
      }
    } catch (err) {
      if (!cancelRequested) {
        showError("compare-error", err.message);
      }
    } finally {
      if (fallbackTimer) {
        clearInterval(fallbackTimer);
        fallbackTimer = null;
      }
      closeAnalysisProgressModal();
      setButtonLoading(btn, status, false, "Start Analyzing", "");
      if (cancelRequested && status) {
        status.textContent = "Analysis cancelled.";
      }
    }
  });

  /* ── Inspect Sample Pills & Action ─────────────────────────────────────── */
  document.querySelectorAll(".inspect-sample").forEach(function (pill) {
    pill.addEventListener("click", function () {
      document.getElementById("inspect-target").value = pill.getAttribute("data-target") || "";
    });
  });

  document.getElementById("inspect-run").addEventListener("click", async function () {
    hideError("inspect-error");
    const btn = document.getElementById("inspect-run");
    const status = document.getElementById("inspect-status");
    const target = document.getElementById("inspect-target").value.trim();

    if (!target) {
      showError("inspect-error", "Please enter a Bitcoin address or block:<height>.");
      return;
    }

    const body = {
      target: target,
      deep: document.getElementById("inspect-deep").checked,
      use_arkham: document.getElementById("inspect-arkham").checked,
      arkham_api_key: document.getElementById("inspect-arkham-key").value || null,
    };

    setButtonLoading(btn, status, true, "Inspect Target", "Inspecting target...");
    try {
      const res = await apiJson("/api/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      renderInspectReport(res);
    } catch (err) {
      showError("inspect-error", err.message);
    } finally {
      setButtonLoading(btn, status, false, "Inspect Target", "");
    }
  });

  /* ── Era Index Actions ─────────────────────────────────────────────────── */
  function renderEraStats(st) {
    const grid = document.getElementById("era-stats-grid");
    clearNode(grid);
    const rangeStr = st.min_height !== null && st.max_height !== null ? "#" + st.min_height + "..#" + st.max_height : "empty";
    [
      { lbl: "Indexed Blocks", val: String(st.total_blocks || 0) },
      { lbl: "Height Range", val: rangeStr },
      { lbl: "Patoshi-Band Blocks", val: String(st.patoshi_lsb_blocks || 0) },
      { lbl: "Payout Addresses", val: String(st.distinct_payout_addresses || 0) },
    ].forEach(function (k) {
      const tile = el("div", "kpi-tile");
      tile.appendChild(el("div", "kpi-label", k.lbl));
      tile.appendChild(el("div", "kpi-value", k.val));
      grid.appendChild(tile);
    });
  }

  async function loadEraStatus() {
    hideError("era-error");
    try {
      const p = document.getElementById("era-path").value.trim();
      const qs = p ? "?path=" + encodeURIComponent(p) : "";
      const st = await apiJson("/api/era-index/status" + qs);
      renderEraStats(st);
    } catch (err) {
      showError("era-error", err.message);
    }
  }

  function renderSlopeDiscovery(res) {
    const box = document.getElementById("era-results");
    clearNode(box);
    box.classList.remove("hidden");

    const card = el("div", "card");
    card.appendChild(el("h2", "section-title", "RANSAC Sibling Discovery Around Block #" + res.target_height));
    if (res.warning) {
      card.appendChild(el("div", "alert-box", res.warning));
      box.appendChild(card);
      return;
    }

    const tr = res.matched_track;
    if (!tr) {
      card.appendChild(el("p", "section-desc", "Scanned " + res.window_blocks_scanned + " local blocks; no continuous CPU extraNonce track matched block #" + res.target_height + "."));
      box.appendChild(card);
      return;
    }

    card.appendChild(
      el(
        "p",
        "section-desc",
        "Matched track #" + tr.height_range[0] + "..#" + tr.height_range[1] +
          " (" + tr.inlier_count + " inliers, R^2=" + tr.r2 + ", ~" + tr.estimated_hashrate_mhs + " MH/s)."
      )
    );

    const wrap = el("div", "table-wrap");
    const tbl = el("table");
    const th = el("thead");
    const htr = el("tr");
    ["Height", "Timestamp", "ExtraNonce", "Nonce LSB", "Patoshi Band", "Derived Payout Address"].forEach(function (c) { htr.appendChild(el("th", "", c)); });
    th.appendChild(htr);
    tbl.appendChild(th);

    const tb = el("tbody");
    (res.sibling_blocks || []).forEach(function (b) {
      const r = el("tr");
      r.appendChild(el("td", "", String(b.height)));
      r.appendChild(el("td", "", fmtTs(b.timestamp)));
      r.appendChild(el("td", "", b.extra_nonce_int !== null && b.extra_nonce_int !== undefined ? String(b.extra_nonce_int) : "-"));
      r.appendChild(el("td", "", String(b.nonce_lsb)));
      r.appendChild(el("td", "", b.patoshi_lsb ? "Yes" : "No"));
      r.appendChild(el("td", "", (b.payout_addresses || []).join(", ") || "-"));
      tb.appendChild(r);
    });
    tbl.appendChild(tb);
    wrap.appendChild(tbl);
    card.appendChild(wrap);
    box.appendChild(card);
  }

  document.getElementById("era-refresh").addEventListener("click", loadEraStatus);

  document.getElementById("slope-run").addEventListener("click", async function () {
    hideError("era-error");
    const btn = document.getElementById("slope-run");
    setButtonLoading(btn, null, true, "Find Sibling Blocks", "Scanning...");
    try {
      const res = await apiJson("/api/era-index/find-slope", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          height: Number(document.getElementById("slope-height").value || 9),
          window: Number(document.getElementById("slope-window").value || 200),
          path: document.getElementById("era-path").value.trim() || null,
        }),
      });
      renderSlopeDiscovery(res);
    } catch (err) {
      showError("era-error", err.message);
    } finally {
      setButtonLoading(btn, null, false, "Find Sibling Blocks", "");
    }
  });

  document.getElementById("idx-run").addEventListener("click", async function () {
    hideError("era-error");
    const btn = document.getElementById("idx-run");
    setButtonLoading(btn, null, true, "Index Height Range", "Indexing...");
    try {
      const res = await apiJson("/api/era-index/index", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          start: Number(document.getElementById("idx-start").value || 0),
          end: Number(document.getElementById("idx-end").value || 50),
          path: document.getElementById("era-path").value.trim() || null,
        }),
      });
      if (res.stats) renderEraStats(res.stats);
      const box = document.getElementById("era-results");
      clearNode(box);
      box.classList.remove("hidden");
      const ir = res.index_result || {};
      const c = el("div", "card");
      c.appendChild(el("h2", "section-title", "Indexing Complete (#" + ir.start + "..#" + ir.end + ")"));
      c.appendChild(el("p", "section-desc", "Newly indexed: " + ir.newly_indexed + " | Already cached: " + ir.already_indexed + " | Failed: " + (ir.failed_heights || []).length));
      box.appendChild(c);
    } catch (err) {
      showError("era-error", err.message);
    } finally {
      setButtonLoading(btn, null, false, "Index Height Range", "");
    }
  });

  /* ── Interactive Movable Bubbles in Landing Page Hero Preview ─────────── */
  function initLandingHeroGraph() {
    const svg = document.getElementById("landing-hero-svg");
    if (!svg) return;

    const W = 380;
    const H = 270;
    clearNode(svg);

    const defs = svgEl("defs");
    const pat = svgEl("pattern", { id: "heroDots", width: 18, height: 18, patternUnits: "userSpaceOnUse" });
    pat.appendChild(svgEl("circle", { cx: 2, cy: 2, r: 1, fill: "var(--hero-dot)" }));
    defs.appendChild(pat);
    svg.appendChild(defs);
    svg.appendChild(svgEl("rect", { width: W, height: H, fill: "url(#heroDots)" }));

    const edgeLayer = svgEl("g");
    const nodeLayer = svgEl("g");
    svg.appendChild(edgeLayer);
    svg.appendChild(nodeLayer);

    const nodes = [
      { id: "blk9", label: "Blk 9", initX: 92, initY: 90, x: 92, y: 90, r: 28, ringR: 34, solid: true, vx: 0, vy: 0, renderX: 92, renderY: 90 },
      { id: "blk10", label: "Blk 10", initX: 210, initY: 66, x: 210, y: 66, r: 28, ringR: 34, solid: true, vx: 0, vy: 0, renderX: 210, renderY: 66 },
      { id: "blk13", label: "Blk 13", initX: 180, initY: 182, x: 180, y: 182, r: 26, ringR: 32, solid: true, vx: 0, vy: 0, renderX: 180, renderY: 182 },
      { id: "blk78", label: "Blk 78", sub: "Singleton", initX: 306, initY: 184, x: 306, y: 184, r: 25, ringR: 0, solid: false, vx: 0, vy: 0, renderX: 306, renderY: 184 },
    ];
    const nodeById = new Map();
    nodes.forEach(function (n) { nodeById.set(n.id, n); });

    const edges = [
      { a: "blk9", b: "blk10", score: "91.4", width: "2.6", dashed: false },
      { a: "blk9", b: "blk13", score: "84.6", width: "2.2", dashed: false },
      { a: "blk10", b: "blk13", score: "82.1", width: "2.4", dashed: false },
      { a: "blk10", b: "blk78", score: null, width: "1.4", dashed: true },
    ];

    const solidAdj = new Map();
    nodes.forEach(function (n) { solidAdj.set(n.id, []); });
    edges.forEach(function (e) {
      if (e.dashed) return;
      solidAdj.get(e.a).push(e.b);
      solidAdj.get(e.b).push(e.a);
    });

    const edgeVisuals = [];
    edges.forEach(function (e) {
      const attrs = {
        x1: 0,
        y1: 0,
        x2: 0,
        y2: 0,
        stroke: e.dashed ? "var(--graph-edge-weak)" : "var(--ink)",
        "stroke-width": e.width,
      };
      if (e.dashed) attrs["stroke-dasharray"] = "5 4";
      const line = svgEl("line", attrs);
      edgeLayer.appendChild(line);

      let badge = null;
      if (e.score) {
        badge = svgEl("g");
        badge.appendChild(svgEl("rect", {
          x: -19,
          y: -9,
          width: 38,
          height: 18,
          rx: 9,
          fill: "var(--bg)",
          stroke: "var(--ink)",
          "stroke-width": "1.2",
        }));
        badge.appendChild(svgEl("text", {
          x: 0,
          y: 3.5,
          "text-anchor": "middle",
          "font-family": "monospace",
          "font-size": "10",
          "font-weight": "700",
          fill: "var(--ink)",
        }, e.score));
        edgeLayer.appendChild(badge);
      }
      edgeVisuals.push({ edge: e, line: line, badge: badge });
    });

    function updateEdges() {
      edgeVisuals.forEach(function (ev) {
        const a = nodeById.get(ev.edge.a);
        const b = nodeById.get(ev.edge.b);
        ev.line.setAttribute("x1", a.x.toFixed(1));
        ev.line.setAttribute("y1", a.y.toFixed(1));
        ev.line.setAttribute("x2", b.x.toFixed(1));
        ev.line.setAttribute("y2", b.y.toFixed(1));
        if (ev.badge) {
          ev.badge.setAttribute("transform", "translate(" + ((a.x + b.x) / 2).toFixed(1) + "," + ((a.y + b.y) / 2).toFixed(1) + ")");
        }
      });
    }

    function clampHeroNode(nd) {
      const padBottom = nd.sub ? nd.r + 22 : nd.r + 10;
      nd.x = Math.max(nd.r + 10, Math.min(W - nd.r - 10, nd.x));
      nd.y = Math.max(nd.r + 10, Math.min(H - padBottom, nd.y));
    }

    function clientToHeroSvg(clientX, clientY, invCtm) {
      if (!invCtm) return { x: W / 2, y: H / 2 };
      const pt = svg.createSVGPoint();
      pt.x = clientX;
      pt.y = clientY;
      const res = pt.matrixTransform(invCtm);
      return { x: res.x, y: res.y };
    }

    let dragState = null;
    let rafId = null;
    let lastMs = 0;
    const nodeGroups = new Map();

    function stepHeroPhysics(now) {
      if (!svg.isConnected) {
        rafId = null;
        return;
      }
      const dt = lastMs ? Math.min(2.0, Math.max(0.25, (now - lastMs) / 16.67)) : 1.0;
      lastMs = now;

      const dragged = dragState ? dragState.nd : null;
      if (dragState && dragged) {
        const prevX = dragged.x;
        const prevY = dragged.y;
        const follow = 1 - Math.pow(0.35, dt);
        dragged.x += (dragState.targetX - dragged.x) * follow;
        dragged.y += (dragState.targetY - dragged.y) * follow;
        clampHeroNode(dragged);
        dragState.velX = (dragged.x - prevX) / dt;
        dragState.velY = (dragged.y - prevY) / dt;
        dragged.vx = 0;
        dragged.vy = 0;

        (solidAdj.get(dragged.id) || []).forEach(function (nid) {
          const nbr = nodeById.get(nid);
          if (!nbr) return;
          const dx = dragged.x - nbr.x;
          const dy = dragged.y - nbr.y;
          const dist = Math.hypot(dx, dy) || 1;
          const rest = dragged.r + nbr.r + 62;
          if (dist > rest) {
            const pull = Math.min(1.4, (dist - rest) * 0.015) * dt;
            nbr.vx += (dx / dist) * pull;
            nbr.vy += (dy / dist) * pull;
          }
        });
      }

      let maxSpeed = 0;
      const damp = Math.pow(0.84, dt);
      nodes.forEach(function (nd) {
        if (nd === dragged) return;
        nd.x += nd.vx * dt;
        nd.y += nd.vy * dt;
        nd.vx *= damp;
        nd.vy *= damp;
        if (Math.abs(nd.vx) < 0.03) nd.vx = 0;
        if (Math.abs(nd.vy) < 0.03) nd.vy = 0;
        clampHeroNode(nd);
        maxSpeed = Math.max(maxSpeed, Math.hypot(nd.vx, nd.vy));
      });

      if (dragState || maxSpeed > 0.1) {
        for (let i = 0; i < nodes.length; i += 1) {
          for (let j = i + 1; j < nodes.length; j += 1) {
            const a = nodes[i];
            const b = nodes[j];
            const dx = b.x - a.x;
            const dy = b.y - a.y;
            const dist = Math.hypot(dx, dy) || 0.01;
            const minSep = a.r + b.r + 14;
            if (dist < minSep) {
              const overlap = (minSep - dist) * 0.24;
              const nx = dx / dist;
              const ny = dy / dist;
              if (a === dragged) {
                b.x += nx * overlap;
                b.y += ny * overlap;
                clampHeroNode(b);
              } else if (b === dragged) {
                a.x -= nx * overlap;
                a.y -= ny * overlap;
                clampHeroNode(a);
              } else {
                a.x -= nx * overlap * 0.5;
                a.y -= ny * overlap * 0.5;
                b.x += nx * overlap * 0.5;
                b.y += ny * overlap * 0.5;
                clampHeroNode(a);
                clampHeroNode(b);
              }
            }
          }
        }
      }

      let moved = false;
      nodes.forEach(function (nd) {
        if (Math.abs(nd.x - nd.renderX) > 0.03 || Math.abs(nd.y - nd.renderY) > 0.03) {
          nd.renderX = nd.x;
          nd.renderY = nd.y;
          const grp = nodeGroups.get(nd.id);
          if (grp) grp.setAttribute("transform", "translate(" + nd.x.toFixed(1) + "," + nd.y.toFixed(1) + ")");
          moved = true;
        }
      });
      if (moved) updateEdges();

      if (dragState || maxSpeed > 0.08) {
        rafId = window.requestAnimationFrame(stepHeroPhysics);
      } else {
        rafId = null;
        lastMs = 0;
      }
    }

    function ensureHeroAnim() {
      if (rafId !== null) return;
      lastMs = 0;
      rafId = window.requestAnimationFrame(stepHeroPhysics);
    }

    nodes.forEach(function (nd) {
      const g = svgEl("g", {
        class: "hero-bubble-node",
        transform: "translate(" + nd.x.toFixed(1) + "," + nd.y.toFixed(1) + ")",
      });

      if (nd.ringR) {
        g.appendChild(svgEl("circle", {
          cx: 0,
          cy: 0,
          r: nd.ringR,
          fill: "none",
          stroke: "var(--ink)",
          "stroke-opacity": "0.16",
          "stroke-width": "2",
        }));
      }

      const circleAttrs = {
        class: "hero-bubble-circle",
        cx: 0,
        cy: 0,
        r: nd.r,
        fill: nd.solid ? "var(--ink)" : "var(--bg)",
      };
      if (!nd.solid) {
        circleAttrs.stroke = "var(--ink)";
        circleAttrs["stroke-width"] = "2";
      }
      g.appendChild(svgEl("circle", circleAttrs));

      g.appendChild(svgEl("text", {
        x: 0,
        y: 4,
        "text-anchor": "middle",
        "font-family": "monospace",
        "font-size": "10",
        "font-weight": "700",
        fill: nd.solid ? "var(--bg)" : "var(--ink)",
      }, nd.label));

      if (nd.sub) {
        g.appendChild(svgEl("text", {
          x: 0,
          y: nd.r + 15,
          "text-anchor": "middle",
          "font-family": "sans-serif",
          "font-size": "9.5",
          fill: "var(--ink-muted)",
        }, nd.sub));
      }

      g.addEventListener("pointerdown", function (ev) {
        if (ev.pointerType === "mouse" && ev.button !== 0) return;
        ev.stopPropagation();
        ev.preventDefault();
        const ctm = svg.getScreenCTM();
        const invCtm = ctm ? ctm.inverse() : null;
        const pos = invCtm ? clientToHeroSvg(ev.clientX, ev.clientY, invCtm) : { x: nd.x, y: nd.y };
        nd.vx = 0;
        nd.vy = 0;
        dragState = {
          nd: nd,
          invCtm: invCtm,
          grabOffset: { x: nd.x - pos.x, y: nd.y - pos.y },
          targetX: nd.x,
          targetY: nd.y,
          velX: 0,
          velY: 0,
        };
        nodeLayer.appendChild(g);
        g.classList.add("is-dragging");
        if (g.setPointerCapture) {
          try { g.setPointerCapture(ev.pointerId); } catch (_e) {}
        }
        ensureHeroAnim();
      });

      g.addEventListener("pointermove", function (ev) {
        if (!dragState || dragState.nd !== nd) return;
        const inv = dragState.invCtm || (svg.getScreenCTM() ? svg.getScreenCTM().inverse() : null);
        const pos = clientToHeroSvg(ev.clientX, ev.clientY, inv);
        const padBottom = nd.sub ? nd.r + 22 : nd.r + 10;
        dragState.targetX = Math.max(nd.r + 10, Math.min(W - nd.r - 10, pos.x + dragState.grabOffset.x));
        dragState.targetY = Math.max(nd.r + 10, Math.min(H - padBottom, pos.y + dragState.grabOffset.y));
      });

      function endHeroDrag(ev) {
        if (!dragState || dragState.nd !== nd) return;
        g.classList.remove("is-dragging");
        if (g.releasePointerCapture) {
          try { g.releasePointerCapture(ev.pointerId); } catch (_e) {}
        }
        nd.vx = Math.max(-10, Math.min(10, dragState.velX * 0.55));
        nd.vy = Math.max(-10, Math.min(10, dragState.velY * 0.55));
        dragState = null;
        ensureHeroAnim();
      }

      g.addEventListener("pointerup", endHeroDrag);
      g.addEventListener("pointercancel", endHeroDrag);
      nodeLayer.appendChild(g);
      nodeGroups.set(nd.id, g);
    });

    updateEdges();

    function resetHeroNodes() {
      dragState = null;
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
      lastMs = 0;
      nodes.forEach(function (nd) {
        nd.x = nd.initX;
        nd.y = nd.initY;
        nd.vx = 0;
        nd.vy = 0;
        nd.renderX = nd.initX;
        nd.renderY = nd.initY;
        const grp = nodeGroups.get(nd.id);
        if (grp) {
          grp.classList.remove("is-dragging");
          grp.setAttribute("transform", "translate(" + nd.x.toFixed(1) + "," + nd.y.toFixed(1) + ")");
        }
      });
      updateEdges();
    }

    return { reset: resetHeroNodes };
  }

  /* ── Interactive Desktop-Style Hero Application Window ─────────────────── */
  let heroAudioCtx = null;

  function playHeroWindowAudio(kind) {
    try {
      const AudioCtor = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtor) return;
      if (!heroAudioCtx) heroAudioCtx = new AudioCtor();
      if (heroAudioCtx.state === "suspended") heroAudioCtx.resume();
      const now = heroAudioCtx.currentTime;

      if (kind === "click") {
        const osc = heroAudioCtx.createOscillator();
        const gain = heroAudioCtx.createGain();
        osc.type = "triangle";
        osc.frequency.setValueAtTime(840, now);
        osc.frequency.exponentialRampToValueAtTime(380, now + 0.025);
        gain.gain.setValueAtTime(0.028, now);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.028);
        osc.connect(gain);
        gain.connect(heroAudioCtx.destination);
        osc.start(now);
        osc.stop(now + 0.03);
      } else if (kind === "crt-off") {
        const osc = heroAudioCtx.createOscillator();
        const gain = heroAudioCtx.createGain();
        osc.type = "sine";
        osc.frequency.setValueAtTime(2400, now);
        osc.frequency.exponentialRampToValueAtTime(95, now + 0.36);
        gain.gain.setValueAtTime(0.032, now);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.38);
        osc.connect(gain);
        gain.connect(heroAudioCtx.destination);
        osc.start(now);
        osc.stop(now + 0.39);

        const thump = heroAudioCtx.createOscillator();
        const thumpGain = heroAudioCtx.createGain();
        thump.type = "triangle";
        thump.frequency.setValueAtTime(135, now);
        thump.frequency.exponentialRampToValueAtTime(44, now + 0.11);
        thumpGain.gain.setValueAtTime(0.035, now);
        thumpGain.gain.exponentialRampToValueAtTime(0.0001, now + 0.12);
        thump.connect(thumpGain);
        thumpGain.connect(heroAudioCtx.destination);
        thump.start(now);
        thump.stop(now + 0.13);
      } else if (kind === "crt-on") {
        const osc = heroAudioCtx.createOscillator();
        const gain = heroAudioCtx.createGain();
        osc.type = "sine";
        osc.frequency.setValueAtTime(120, now);
        osc.frequency.exponentialRampToValueAtTime(1180, now + 0.32);
        gain.gain.setValueAtTime(0.001, now);
        gain.gain.linearRampToValueAtTime(0.028, now + 0.07);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.38);
        osc.connect(gain);
        gain.connect(heroAudioCtx.destination);
        osc.start(now);
        osc.stop(now + 0.39);
      }
    } catch (_e) {
      // Ignore audio errors on restricted/headless environments
    }
  }

  function initHeroAppWindow(heroGraphCtrl) {
    const slot = document.getElementById("hero-preview-slot");
    const shell = document.getElementById("hero-app-window-shell");
    const win = document.getElementById("hero-app-window");
    const titleEl = document.getElementById("hero-window-title");
    const hudEl = document.getElementById("hero-window-hud");
    const minBtn = document.getElementById("hero-win-min");
    const maxBtn = document.getElementById("hero-win-max");
    const closeBtn = document.getElementById("hero-win-close");
    if (!slot || !shell || !win || !titleEl || !hudEl || !minBtn || !maxBtn || !closeBtn) return;

    const BASE_TITLE = "RELATIONSHIP GRAPH";
    let isMinimized = false;
    let isFullscreen = false;
    let isRebooting = false;
    let hudTimer = null;
    let portalEl = null;
    let placeholderEl = null;
    let prevBodyOverflow = "";
    let lastNormalHeight = 0;

    function captureNormalHeight() {
      if (!isMinimized && !isFullscreen) {
        const h = Math.round(shell.getBoundingClientRect().height);
        if (h > 60) lastNormalHeight = h;
      }
    }

    function showHud(label) {
      if (hudTimer !== null) {
        window.clearTimeout(hudTimer);
        hudTimer = null;
      }
      hudEl.textContent = label;
      hudEl.classList.add("is-visible");
      hudTimer = window.setTimeout(function () {
        hudEl.classList.remove("is-visible");
        hudTimer = null;
      }, 1500);
    }

    function syncWindowUI() {
      const collapsed = isMinimized && !isFullscreen;
      titleEl.textContent = isFullscreen ? BASE_TITLE + " [FULLSCREEN]" : BASE_TITLE;
      win.classList.toggle("is-minimized", collapsed);
      shell.classList.toggle("is-minimized", collapsed);
      win.dataset.windowState = isFullscreen ? "fullscreen" : (collapsed ? "minimized" : "normal");
      minBtn.setAttribute(
        "aria-label",
        isFullscreen ? "Restore normal size" : (collapsed ? "Expand window" : "Minimize window")
      );
      minBtn.title = isFullscreen ? "Restore Normal Size" : (collapsed ? "Restore" : "Minimize");
      maxBtn.setAttribute("aria-label", isFullscreen ? "Exit fullscreen" : "Maximize window");
      maxBtn.title = isFullscreen ? "Restore Normal Size" : "Maximize";
    }

    function exitFullscreen(announce) {
      if (!isFullscreen) return;
      isFullscreen = false;
      if (placeholderEl && placeholderEl.parentNode === slot) {
        slot.insertBefore(shell, placeholderEl);
        placeholderEl.remove();
      } else {
        slot.appendChild(shell);
      }
      placeholderEl = null;
      if (portalEl) {
        portalEl.remove();
        portalEl = null;
      }
      document.body.style.overflow = prevBodyOverflow;
      syncWindowUI();
      if (announce) showHud("Restored Normal Size");
    }

    function enterFullscreen() {
      if (isFullscreen) return;
      captureNormalHeight();
      const rect = shell.getBoundingClientRect();
      placeholderEl = document.createElement("div");
      placeholderEl.className = "hero-window-placeholder";
      placeholderEl.style.height = Math.max(44, lastNormalHeight || Math.round(rect.height)) + "px";
      slot.appendChild(placeholderEl);

      portalEl = document.createElement("div");
      portalEl.id = "hero-window-portal";
      portalEl.className = "hero-window-portal";
      portalEl.setAttribute("role", "dialog");
      portalEl.setAttribute("aria-modal", "true");
      portalEl.setAttribute("aria-label", BASE_TITLE + " Fullscreen");

      const portalInner = document.createElement("div");
      portalInner.className = "hero-window-portal-inner";
      portalInner.appendChild(shell);
      portalEl.appendChild(portalInner);

      portalEl.addEventListener("click", function (ev) {
        if (ev.target === portalEl && !isRebooting) {
          playHeroWindowAudio("click");
          exitFullscreen(true);
        }
      });

      prevBodyOverflow = document.body.style.overflow;
      document.body.style.overflow = "hidden";
      document.body.appendChild(portalEl);

      isMinimized = false;
      isFullscreen = true;
      syncWindowUI();
      window.requestAnimationFrame(function () {
        if (portalEl) portalEl.classList.add("is-open");
      });
      showHud("Fullscreen Mode");
    }

    minBtn.addEventListener("click", function () {
      if (isRebooting) return;
      playHeroWindowAudio("click");
      if (isFullscreen) {
        exitFullscreen(true);
        return;
      }
      if (!isMinimized) {
        captureNormalHeight();
        isMinimized = true;
        syncWindowUI();
        showHud("Minimized Window");
      } else {
        isMinimized = false;
        syncWindowUI();
        showHud("Restored Normal Size");
      }
    });

    maxBtn.addEventListener("click", function () {
      if (isRebooting) return;
      playHeroWindowAudio("click");
      if (isFullscreen) {
        exitFullscreen(true);
        return;
      }
      if (isMinimized) {
        isMinimized = false;
        syncWindowUI();
      }
      enterFullscreen();
    });

    closeBtn.addEventListener("click", function () {
      if (isRebooting) return;
      isRebooting = true;
      if (hudTimer !== null) {
        window.clearTimeout(hudTimer);
        hudTimer = null;
      }
      hudEl.classList.remove("is-visible");
      playHeroWindowAudio("crt-off");

      const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      const shutoffMs = reducedMotion ? 180 : 450;
      const blackoutMs = reducedMotion ? 160 : 400;
      const rebootMs = reducedMotion ? 180 : 450;

      win.classList.remove("is-crt-blackout", "is-crt-rebooting");
      void win.offsetWidth;
      win.classList.add("is-crt-shutoff");

      window.setTimeout(function () {
        win.classList.remove("is-crt-shutoff");
        win.classList.add("is-crt-blackout");
        if (isMinimized) {
          isMinimized = false;
          syncWindowUI();
        }
        if (heroGraphCtrl && typeof heroGraphCtrl.reset === "function") {
          heroGraphCtrl.reset();
        }

        window.setTimeout(function () {
          playHeroWindowAudio("crt-on");
          win.classList.remove("is-crt-blackout");
          void win.offsetWidth;
          win.classList.add("is-crt-rebooting");

          window.setTimeout(function () {
            win.classList.remove("is-crt-rebooting");
            isRebooting = false;
            showHud("System Rebooted");
          }, rebootMs);
        }, blackoutMs);
      }, shutoffMs);
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && isFullscreen && !isRebooting) {
        playHeroWindowAudio("click");
        exitFullscreen(true);
      }
    });

    window.addEventListener("popstate", function () {
      if (isFullscreen) exitFullscreen(false);
    });

    syncWindowUI();
  }

  /* ── Support Us Modal (2 Wallets: Bitcoin + EVM, Hover-and-Click Auto-Copy) ─ */
  const SUPPORT_WALLETS = {
    btc: "bc1q_ADD_YOUR_BITCOIN_ADDRESS_HERE",
    evm: "0xADD_YOUR_EVM_WALLET_ADDRESS_HERE",
  };

  function copyTextToClipboard(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      return navigator.clipboard.writeText(text).catch(function () {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        try {
          document.execCommand("copy");
        } finally {
          document.body.removeChild(ta);
        }
      });
    }
    return new Promise(function (resolve) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
      } finally {
        document.body.removeChild(ta);
      }
      resolve();
    });
  }

  function initSupportModal() {
    const modal = document.getElementById("support-modal");
    const closeBtn = document.getElementById("support-modal-close");
    const btcEl = document.getElementById("support-btc-addr");
    const evmEl = document.getElementById("support-evm-addr");
    const statusEl = document.getElementById("support-copy-status");
    if (!modal || !btcEl || !evmEl) return;

    btcEl.textContent = SUPPORT_WALLETS.btc;
    evmEl.textContent = SUPPORT_WALLETS.evm;
    let statusTimer = null;

    function openSupportModal() {
      if (statusEl) statusEl.textContent = "";
      modal.querySelectorAll(".support-addr-field").forEach(function (field) {
        field.classList.remove("is-copied");
        const lbl = field.querySelector(".support-copy-label");
        if (lbl) lbl.textContent = "Copy";
      });
      modal.classList.remove("hidden");
    }

    function closeSupportModal() {
      modal.classList.add("hidden");
    }

    document.querySelectorAll("[data-open-support]").forEach(function (btn) {
      btn.addEventListener("click", openSupportModal);
    });
    if (closeBtn) {
      closeBtn.addEventListener("click", closeSupportModal);
    }
    modal.addEventListener("click", function (ev) {
      if (ev.target === modal) closeSupportModal();
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && !modal.classList.contains("hidden")) {
        closeSupportModal();
      }
    });

    modal.querySelectorAll(".support-addr-field").forEach(function (field) {
      let fieldTimer = null;
      function triggerCopy() {
        const key = field.getAttribute("data-copy-wallet");
        const addr = SUPPORT_WALLETS[key] || "";
        if (!addr) return;
        copyTextToClipboard(addr).then(function () {
          const lbl = field.querySelector(".support-copy-label");
          field.classList.add("is-copied");
          if (lbl) lbl.textContent = "\u2713 Copied";
          if (statusEl) {
            statusEl.textContent = (key === "btc" ? "Bitcoin" : "EVM") + " wallet address copied to clipboard.";
          }
          if (fieldTimer !== null) window.clearTimeout(fieldTimer);
          fieldTimer = window.setTimeout(function () {
            field.classList.remove("is-copied");
            if (lbl) lbl.textContent = "Copy";
            fieldTimer = null;
          }, 1800);
          if (statusTimer !== null) window.clearTimeout(statusTimer);
          statusTimer = window.setTimeout(function () {
            if (statusEl) statusEl.textContent = "";
            statusTimer = null;
          }, 2400);
        });
      }

      field.addEventListener("click", triggerCopy);
      field.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          triggerCopy();
        }
      });
    });
  }

  /* ── Initialize Workspace & Theme Toggle ───────────────────────────────── */
  document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
    btn.addEventListener("click", toggleTheme);
  });
  applyThemeDom(document.documentElement.classList.contains("dark"));
  renderWalletStack(false);
  initMeta();
  initSupportModal();
  const heroGraphCtrl = initLandingHeroGraph();
  initHeroAppWindow(heroGraphCtrl);
  navigateTo(window.location.pathname + window.location.search, false);
})();
