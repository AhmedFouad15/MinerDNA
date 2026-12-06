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
    try {
      localStorage.setItem(THEME_STORAGE_KEY, isDark ? "dark" : "light");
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

  /* ── Mode Intro Pop-ups & Technical Guide Subpages ─────────────────────── */
  const MODE_GUIDES = {
    compare: {
      modeKey: "compare",
      name: "Investigate",
      route: "/investigate",
      guideRoute: "/guide/investigate",
      eyebrow: "MODE 01 \u00b7 MULTI-WALLET FORENSICS",
      brief:
        "Use Investigate Mode to determine whether multiple Bitcoin wallets or mined blocks belong to the same miner or entity. Compare 2 to 200 addresses or blocks across 18 independent forensic signals to uncover shared hardware rigs and connected clusters.",
      highlights: [
        "Tests hardware nonces, pre-BIP34 RANSAC CPU extraNonce slopes, coinbase templates, and K-hop on-chain flow.",
        "Groups correlated targets into clusters with interactive bubble network inspection and Arkham OSINT links.",
        "Exports signed-off PDF, standalone HTML, and structured JSON reports."
      ],
      lead:
        "Investigate decomposes every unique pair of targets across miner-layer fingerprints and dust-filtered on-chain transaction graphs, then clusters strongly linked entities above your similarity threshold.",
      sections: [
        {
          title: "1. Watchlist Input, Batch Import & Scope",
          intro: "Build watchlists progressively or upload spreadsheets and JSON files without manual formatting.",
          bullets: [
            [{ text: "Accepts " }, { code: "2..200" }, { text: " targets mixing P2PKH (" }, { code: "1..." }, { text: "), SegWit (" }, { code: "bc1q..." }, { text: "), Taproot (" }, { code: "bc1p..." }, { text: "), and coinbase height tokens (" }, { code: "block:<height>" }, { text: ")." }],
            [{ text: "Supports drag-and-drop " }, { code: ".xlsx" }, { text: " & " }, { code: ".json" }, { text: " import via " }, { code: "POST /api/import-wallets" }, { text: " plus instant Quick Tests on historical miner presets." }],
            [{ text: "Optional " }, { code: "Arkham Entity Names (OSINT)" }, { text: " enriches wallet and cluster attributions with explicit source-wallet provenance while never modifying linkage scores." }]
          ]
        },
        {
          title: "2. Hardware, Coinbase & Clock Fingerprints",
          intro: "Evaluates coinbase construction and 32-bit block header artifacts mined by each target.",
          bullets: [
            [{ code: "nonce_patterns" }, { text: " & " }, { code: "nonce_nibbles" }, { text: ": measures Patoshi LSB band (" }, { code: "[0..9] U [19..58]" }, { text: ", 19.53% baseline), OrganOfCorti sub-bands, and Oskarsdottir & Mallett Z/P nibble biases." }],
            [{ code: "hardware_generation" }, { text: ", " }, { code: "extranonce_continuity" }, { text: " & " }, { code: "neighbor_ransac_cloud" }, { text: ": classifies host LE CPUs vs ByteReverse GPUs and fits piecewise linear RANSAC slopes across surrounding pre-BIP34 blocks." }],
            [{ code: "version_rolling" }, { text: ", " }, { code: "coinbase_structure" }, { text: ", " }, { code: "coinbase_outputs" }, { text: ", " }, { code: "clock_skew_and_era" }, { text: ", " }, { code: "block_time_differences" }, { text: " & " }, { code: "block_policy" }, { text: ": inspects BIP320 bits, pool tags, AuxPoW/OP_RETURN protocols, Lerner clock monotonicity, and fullness." }]
          ]
        },
        {
          title: "3. On-Chain Graph, ECDSA & Behavioral Signals",
          intro: "Traces indirect sweeps and wallet construction fingerprints while resisting spam dust and exchange hubs.",
          bullets: [
            [{ code: "onchain_graph" }, { text: " & " }, { code: "peel_chain_2hop" }, { text: ": checks CoinJoin-guarded CIOH, direct transfers, shared consolidations, and bidirectional " }, { code: "1..4" }, { text: "-hop BFS while dropping " }, { code: "<50,000 sat" }, { text: " dust and blocking high-degree hubs." }],
            [{ code: "ecdsa_signatures" }, { text: " & " }, { code: "tx_behavior" }, { text: ": parses DER " }, { code: "(r, s)" }, { text: " Low-S/High-S, Low-R grinding, nonce " }, { code: "r" }, { text: "-collisions, RBF flags, locktime rules, BIP69 sorting, and guarded change offsets." }],
            [{ code: "dormant_awakening" }, { text: ", " }, { code: "crosschain_fork_reuse" }, { text: " & " }, { code: "circadian_sleep" }, { text: ": evaluates synchronized multi-year wakes, BCH/BSV post-fork spends, and circular Rayleigh / Mardia-Watson-Wheeler sleep tests." }]
          ]
        },
        {
          title: "4. Score Blending, Clustering & Node Options",
          intro: "Calibrated aggregation prevents noisy single cues or public hubs from inflating cluster membership.",
          bullets: [
            [{ text: "When both miner-layer evidence and strong on-chain graph evidence exist, " }, { code: "scorer.py" }, { text: " uses a decomposed " }, { code: "55% / 45%" }, { text: " weighted blend." }],
            [{ text: "Pairs scoring " }, { code: ">= threshold" }, { text: " (default " }, { code: "65/100" }, { text: ") connect in the interactive SVG bubble graph and cluster components." }],
            [{ text: "Under Advanced Options, supply local " }, { code: "Era Index SQLite" }, { text: ", " }, { code: "Esplora" }, { text: ", " }, { code: "Electrum" }, { text: ", or " }, { code: "Bitcoin Core RPC" }, { text: " endpoints for high-speed batch runs." }]
          ]
        }
      ]
    },
    inspect: {
      modeKey: "inspect",
      name: "Inspect",
      route: "/inspect",
      guideRoute: "/guide/inspect",
      eyebrow: "MODE 02 \u00b7 SINGLE-TARGET AUDIT",
      brief:
        "Use Inspect Mode to determine whether a single Bitcoin wallet or mined block matches Satoshi Nakamoto's Patoshi miner fingerprint. Evaluate one address or block height against 7 attribution criteria, header signatures, and sampled mined-block telemetry.",
      highlights: [
        "Evaluates the Patoshi LSB band, OrganOfCorti sub-bands, and nonce nibble anomalies.",
        "Checks pre-BIP34 extraNonce monotonicity, +-50 neighbor RANSAC tracks, and spend status.",
        "Exports single-target PDF and JSON attribution dossiers with optional Arkham verification."
      ],
      lead:
        "Inspect focuses deeply on a single wallet or mined block, auditing low-level coinbase scripts, header timestamps, hardware byte-order signatures, and Patoshi attribution indicators.",
      sections: [
        {
          title: "1. Seven Patoshi / Satoshi Attribution Criteria",
          intro: "Each check emits PASS, FAIL, or INFO evidence plus literature provenance.",
          bullets: [
            [{ code: "Patoshi LSB Band" }, { text: ": checks whether 32-bit block nonces fall inside " }, { code: "[0..9] U [19..58]" }, { text: " (exact 50/256 = 19.53% uniform random probability) and OrganOfCorti/TechMiX sub-bands." }],
            [{ code: "Nibble & Endian Signatures" }, { text: ": evaluates 8-nibble Z/P anomalies (Oskarsdottir & Mallett) alongside host little-endian CPU byte-order checks." }],
            [{ code: "Coinbase & Spend Discipline" }, { text: ": inspects legacy " }, { code: "P2PK" }, { text: " script conventions and classifies reward coins as unspent, early 2009 test spends, or post-Satoshi spends." }]
          ]
        },
        {
          title: "2. Neighbor Context & Clock Consistency",
          intro: "Single coinbases are contextualized against adjacent pre-BIP34 blocks.",
          bullets: [
            [{ text: "Enabling " }, { code: "Deep Inspection" }, { text: " samples " }, { code: "+-50" }, { text: " neighboring blocks to verify monotonic " }, { code: "extraNonce" }, { text: " continuity and RANSAC slope membership." }],
            [{ text: "Verifies Patoshi-era inter-block pacing (" }, { code: ">= 300s" }, { text: " interval floor) and checks header timestamps against Lerner's single-clock rules." }]
          ]
        },
        {
          title: "3. OSINT Provenance & Technical Outputs",
          intro: "Produces an auditable breakdown of every sampled coinbase block.",
          bullets: [
            [{ text: "Optional " }, { code: "Arkham Entity Name (OSINT)" }, { text: " labels recognized wallets with exact source provenance without altering " }, { code: "satoshi_score" }, { text: "." }],
            [{ text: "Renders block-by-block metrics (" }, { code: "Height" }, { text: ", " }, { code: "Nonce Hex" }, { text: ", " }, { code: "LSB" }, { text: ", " }, { code: "ExtraNonce" }, { text: ", " }, { code: "Payout" }, { text: ") and exports to PDF or JSON." }]
          ]
        }
      ]
    },
    era: {
      modeKey: "era",
      name: "Era Index",
      route: "/era-index",
      guideRoute: "/guide/era-index",
      eyebrow: "MODE 03 \u00b7 LOCAL PRE-BIP34 ARCHIVE",
      brief:
        "Use Era Index Mode to discover sibling blocks mined by the same early CPU or rig and accelerate pre-BIP34 lookups offline. Build and query a local SQLite archive of early Bitcoin blocks (#0 .. #227,835) to recover continuous extraNonce tracks in milliseconds with zero API calls.",
      highlights: [
        "Resumable SQLite ingestion of pre-BIP34 coinbase headers, extraNonce, and P2PK payout addresses.",
        "Runs RANSAC linear slope discovery around any target height to reveal co-mined sibling blocks.",
        "Eliminates repeated public API lookups during Investigate and Inspect neighbor scans."
      ],
      lead:
        "Era Index pre-archives historical coinbase metadata before BIP34 height encoding activated at block #227,836, enabling instant offline RANSAC track decomposition.",
      sections: [
        {
          title: "1. Resumable Pre-BIP34 Block Ingestion",
          intro: "Persists block headers and decoded coinbase fields incrementally into SQLite.",
          bullets: [
            [{ text: "Covers heights " }, { code: "0 .. 227,835" }, { text: " (" }, { code: "BIP34_ACTIVATION_HEIGHT = 227,836" }, { text: ") into " }, { code: "era_index.sqlite" }, { text: " or any custom database path." }],
            [{ text: "Web UI processes batches up to " }, { code: "500" }, { text: " blocks per request and skips already-indexed heights; full multi-year spans run via CLI " }, { code: "minerdna index-era" }, { text: "." }],
            [{ text: "Extracts nonce LSB flags, Patoshi-band indicators, decoded integer " }, { code: "extraNonce" }, { text: ", and RIPEMD-160 derived " }, { code: "P2PK" }, { text: " payout addresses." }]
          ]
        },
        {
          title: "2. RANSAC Sibling Block Discovery",
          intro: "Separates interleaved early miners sharing a continuous time-vs-extraNonce trajectory.",
          bullets: [
            [{ text: "Scans a configurable window (" }, { code: "+-10 .. 1,000" }, { text: " blocks) around any target height directly from SQLite." }],
            [{ text: "Fits piecewise linear RANSAC tracks over " }, { code: "(timestamp, extraNonce)" }, { text: " to isolate single physical CPU/rig runs from concurrent miners." }],
            [{ text: "Reports track height span, inlier count, coefficient of determination (" }, { code: "R^2" }, { text: "), estimated hashrate (" }, { code: "MH/s" }, { text: "), and derived payout addresses." }]
          ]
        },
        {
          title: "3. Automatic Pipeline Acceleration",
          intro: "Seamlessly speeds up neighbor context queries across the workspace.",
          bullets: [
            [{ text: "When " }, { code: "era_index.sqlite" }, { text: " is present or configured under Advanced Options, " }, { code: "Investigate" }, { text: " and " }, { code: "Inspect" }, { text: " query local SQLite rows before hitting remote APIs." }],
            [{ text: "Pairs cleanly with custom " }, { code: "Esplora" }, { text: " or " }, { code: "Bitcoin Core RPC" }, { text: " nodes for high-throughput local indexing." }]
          ]
        }
      ]
    }
  };

  /* ── SPA View, Mode Pop-up & Guide Subpage Routing ─────────────────────── */
  const landingView = document.getElementById("view-landing");
  const appView = document.getElementById("view-app");
  let currentModeKey = null;
  let activeIntroModeKey = null;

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

  function renderModeGuide(modeKey) {
    const guide = MODE_GUIDES[modeKey] || MODE_GUIDES.compare;
    const root = document.getElementById("mode-guide-content");
    if (!root) return;
    clearNode(root);

    const topBar = el("div", "guide-topbar");
    const backBtn = el("button", "btn-secondary", "\u2190 Back to " + guide.name);
    backBtn.type = "button";
    backBtn.addEventListener("click", function () {
      navigateTo(guide.route, true, { showIntro: false });
    });
    topBar.appendChild(backBtn);
    topBar.appendChild(el("span", "pill pill-muted", "TECHNICAL DOCUMENTATION \u00b7 " + guide.name.toUpperCase()));
    root.appendChild(topBar);

    const hero = el("div", "card guide-hero");
    hero.appendChild(el("div", "mode-modal-eyebrow", guide.eyebrow));
    hero.appendChild(el("h2", "guide-title", guide.name + " \u2014 Technical Guide"));
    hero.appendChild(el("p", "guide-lead", guide.lead));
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

    const bottomCard = el("div", "card guide-footer-cta");
    bottomCard.appendChild(el("span", "status-note", "Ready to run " + guide.name + "? Return to the interactive workspace with your current inputs preserved."));
    const openWsBtn = el("button", "btn-primary", "Open " + guide.name + " Workspace");
    openWsBtn.type = "button";
    openWsBtn.addEventListener("click", function () {
      navigateTo(guide.route, true, { showIntro: false });
    });
    bottomCard.appendChild(openWsBtn);
    root.appendChild(bottomCard);
  }

  function setActiveTab(tabName, highlightTabName) {
    const navTarget = highlightTabName || tabName;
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

  function navigateTo(routePath, pushState, options) {
    const norm = routePath || "/";
    const opts = options || {};
    if (pushState && window.history && window.history.pushState) {
      window.history.pushState({ path: norm }, "", norm);
    }
    if (norm === "/") {
      closeModeIntroModal();
      currentModeKey = null;
      landingView.classList.remove("hidden");
      appView.classList.add("hidden");
      return;
    }
    landingView.classList.add("hidden");
    appView.classList.remove("hidden");

    if (norm.indexOf("/guide/") === 0) {
      closeModeIntroModal();
      const gSlug = norm.slice("/guide/".length);
      const guideKey = gSlug === "inspect" ? "inspect" : gSlug === "era-index" ? "era" : "compare";
      currentModeKey = guideKey;
      setActiveTab("guide", guideKey);
      renderModeGuide(guideKey);
      if (window.scrollTo) window.scrollTo({ top: 0, behavior: "smooth" });
      return;
    }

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
        navigateTo(guide.guideRoute, true, { showIntro: false });
      }
    });
  }
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && modeIntroModalEl && !modeIntroModalEl.classList.contains("hidden")) {
      closeModeIntroModal();
    }
  });

  window.addEventListener("popstate", function () {
    closeModeIntroModal();
    navigateTo(window.location.pathname, false, { showIntro: false });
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

  /* ── Progressive Wallet Stack (+ Add More / Minimized Rows) ────────────── */
  let nextWalletId = 1;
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

  function updateWalletCounter() {
    const badge = document.getElementById("wallet-count-badge");
    const n = countReadyWallets();
    badge.textContent = n === 1 ? "1 wallet" : n + " wallets";

    const warnBox = document.getElementById("wallet-scale-warning");
    if (!warnBox) return;
    if (n > 10) {
      const pairs = (n * (n - 1)) / 2;
      warnBox.textContent = n >= 25
        ? "Large batch warning: " + n + " wallets (" + pairs + " pairwise comparisons). As the number increases, lookups and forensic checks become slower and may take longer than expected — consider disabling Deep Analysis or using a local node / Era Index."
        : "Performance notice: " + n + " wallets (" + pairs + " pairwise comparisons). As the number increases, fetching and analysis become slower and may take longer than expected.";
      warnBox.classList.remove("hidden");
    } else {
      warnBox.classList.add("hidden");
      warnBox.textContent = "";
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

    const alreadyHasEmptyEnd = walletEntries.some(function (w) { return w.isNew && !w.address.trim(); });
    if (!alreadyHasEmptyEnd) {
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

    let miniNum = 0;
    walletEntries.forEach(function (entry, idx) {
      if (!entry.expanded) {
        miniNum += 1;
        const row = el("div", "wallet-row-mini");

        const main = el("div", "wallet-mini-main");
        main.appendChild(el("span", "wallet-idx-pill", "#" + miniNum));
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
          // Minimize any currently expanded non-empty row, drop trailing blank while editing an existing row
          const curExpanded = walletEntries.findIndex(function (w) { return w.expanded; });
          if (curExpanded !== -1) {
            const addrInp = document.getElementById("active-wallet-addr");
            const lblInp = document.getElementById("active-wallet-label");
            const typedAddr = addrInp ? addrInp.value.trim() : "";
            const typedLbl = lblInp ? lblInp.value.trim() : "";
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
        stack.appendChild(row);
        return;
      }

      /* Active Expanded Card */
      const activeCard = el("div", "wallet-row-active");
      const grid = el("div", "wallet-active-grid");

      const addrWrap = el("div", "wallet-active-field");
      const addrLbl = el("label", "", entry.isNew ? "Next Wallet Address / Block" : "Edit Wallet Address / Block");
      addrLbl.setAttribute("for", "active-wallet-addr");
      const addrInput = el("input");
      addrInput.type = "text";
      addrInput.id = "active-wallet-addr";
      addrInput.spellcheck = false;
      addrInput.value = entry.address;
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
      lblInput.value = entry.label;
      lblInput.placeholder = "e.g. Satoshi Block 9";
      lblInput.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") {
          ev.preventDefault();
          commitActiveBoxAndAddMore();
        }
      });
      lblWrap.appendChild(lblTag);
      lblWrap.appendChild(lblInput);

      const actionBtn = el("button", "btn-add-more", entry.isNew ? "+ Add More" : "Save Row");
      actionBtn.type = "button";
      actionBtn.id = "wallet-add-more-btn";
      actionBtn.addEventListener("click", commitActiveBoxAndAddMore);

      grid.appendChild(addrWrap);
      grid.appendChild(lblWrap);
      grid.appendChild(actionBtn);
      activeCard.appendChild(grid);

      const hintTxt = entry.isNew
        ? "Press Enter or click + Add More to fold this wallet above and open the next row."
        : "Edit address or label above, then click Save Row.";
      activeCard.appendChild(el("div", "wallet-input-hint", hintTxt));

      stack.appendChild(activeCard);
      if (focusActive) {
        setTimeout(function () {
          const node = document.getElementById("active-wallet-addr");
          if (node) node.focus();
        }, 0);
      }
      // Guard unused idx lint
      void idx;
    });

    updateWalletCounter();
  }

  /* ── Excel (.xlsx) & JSON Import Handlers ──────────────────────────────── */
  function showImportNotice(text) {
    const box = document.getElementById("import-notice");
    box.textContent = text;
    box.classList.remove("hidden");
  }

  function hideImportNotice() {
    const box = document.getElementById("import-notice");
    box.classList.add("hidden");
    box.textContent = "";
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
      if (res.skipped && res.skipped.length) {
        msg += " Skipped " + res.skipped.length + " invalid/duplicate/overflow row(s).";
      }
      showImportNotice(msg);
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
    walletEntries = [{ id: nextWalletId++, address: "", label: "", expanded: true, isNew: true }];
    renderWalletStack(true);
  });

  /* ── Arkham Toggle & Metadata Presets ──────────────────────────────────── */
  function bindArkhamToggle(chkId, wrapId) {
    const chk = document.getElementById(chkId);
    const wrap = document.getElementById(wrapId);
    chk.addEventListener("change", function () {
      wrap.classList.toggle("visible", chk.checked);
    });
  }
  bindArkhamToggle("compare-arkham", "compare-arkham-key-wrap");
  bindArkhamToggle("inspect-arkham", "inspect-arkham-key-wrap");

  /* ── Quick Tests on Scenarios Dropdown ────────────────────────────────── */
  const scenariosDropdown = document.getElementById("scenarios-dropdown");
  const scenariosToggleBtn = document.getElementById("scenarios-toggle-btn");
  const scenariosMenu = document.getElementById("compare-presets");

  function openScenariosMenu() {
    if (!scenariosDropdown || !scenariosMenu || !scenariosToggleBtn) return;
    scenariosDropdown.classList.add("open");
    scenariosMenu.classList.remove("hidden");
    scenariosToggleBtn.setAttribute("aria-expanded", "true");
  }

  function closeScenariosMenu() {
    if (!scenariosDropdown || !scenariosMenu || !scenariosToggleBtn) return;
    scenariosDropdown.classList.remove("open");
    scenariosMenu.classList.add("hidden");
    scenariosToggleBtn.setAttribute("aria-expanded", "false");
  }

  if (scenariosToggleBtn) {
    scenariosToggleBtn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      const isOpen = !scenariosMenu.classList.contains("hidden");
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
  });

  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      closeScenariosMenu();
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
      { id: "blk9", label: "Blk 9", x: 92, y: 90, r: 28, ringR: 34, solid: true, vx: 0, vy: 0, renderX: 92, renderY: 90 },
      { id: "blk10", label: "Blk 10", x: 210, y: 66, r: 28, ringR: 34, solid: true, vx: 0, vy: 0, renderX: 210, renderY: 66 },
      { id: "blk13", label: "Blk 13", x: 180, y: 182, r: 26, ringR: 32, solid: true, vx: 0, vy: 0, renderX: 180, renderY: 182 },
      { id: "blk78", label: "Blk 78", sub: "Singleton", x: 306, y: 184, r: 25, ringR: 0, solid: false, vx: 0, vy: 0, renderX: 306, renderY: 184 },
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
  }

  /* ── Initialize Workspace & Theme Toggle ───────────────────────────────── */
  document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
    btn.addEventListener("click", toggleTheme);
  });
  applyThemeDom(document.documentElement.classList.contains("dark"));
  renderWalletStack(false);
  initMeta();
  initLandingHeroGraph();
  navigateTo(window.location.pathname, false);
})();
