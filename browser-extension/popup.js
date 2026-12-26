import {
  EXTENSION_CODECS,
  detectLikelyEncodings,
  transformCodec,
} from "./lib/codec.js";
import {
  computeFileDigests,
  computeTextDigests,
  formatBytes,
  matchExpectedDigest,
} from "./lib/hash_algorithms.js";
import { identifyHashString } from "./lib/identifier.js";
import { analyzePassword, generatePassphrase, generatePassword } from "./lib/passwords.js";

const ext = globalThis.browser || globalThis.chrome;
const $ = (id) => document.getElementById(id);

let currentDigests = {};
let hashMode = "file";

function resolveSystemTheme() {
  return globalThis.matchMedia && globalThis.matchMedia("(prefers-color-scheme: light)").matches
    ? "light"
    : "dark";
}

function applyTheme(mode) {
  const effective = mode === "light" || mode === "dark" ? mode : resolveSystemTheme();
  document.body.setAttribute("data-theme", effective);
}

async function initTheme() {
  const sel = $("themeSelect");
  let saved = "system";
  try {
    if (ext && ext.storage) {
      const res = await ext.storage.local.get(["themeMode"]);
      if (res && ["system", "dark", "light"].includes(res.themeMode)) saved = res.themeMode;
    }
  } catch {}
  sel.value = saved;
  applyTheme(saved);
  sel.addEventListener("change", async () => {
    applyTheme(sel.value);
    try {
      if (ext && ext.storage) await ext.storage.local.set({ themeMode: sel.value });
    } catch {}
  });
  globalThis.matchMedia?.("(prefers-color-scheme: light)").addEventListener("change", () => {
    if (sel.value === "system") applyTheme("system");
  });
}

function switchTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabName}`);
  });
}

function renderDigests() {
  const tbody = $("digestRows");
  tbody.replaceChildren();
  const upper = $("uppercaseCb").checked;
  const algos = ["MD5", "SHA-1", "SHA-256", "SHA-512", "CRC32"];
  for (const algo of algos) {
    const tr = document.createElement("tr");
    const tdAlgo = document.createElement("td");
    tdAlgo.textContent = algo;

    const raw = currentDigests[algo] || "";
    const shown = raw ? (upper && !raw.startsWith("(") ? raw.toUpperCase() : raw) : "-";
    const tdVal = document.createElement("td");
    tdVal.className = "mono";
    tdVal.textContent = shown;

    const tdAct = document.createElement("td");
    const btn = document.createElement("button");
    btn.className = "btn btn-sm";
    btn.textContent = "Copy";
    btn.disabled = !raw || raw.startsWith("(");
    btn.addEventListener("click", () => {
      navigator.clipboard.writeText(shown);
      btn.textContent = "Copied";
      setTimeout(() => (btn.textContent = "Copy"), 1100);
    });
    tdAct.appendChild(btn);

    tr.append(tdAlgo, tdVal, tdAct);
    tbody.appendChild(tr);
  }
  updateVerifyBadge();
}

function updateVerifyBadge() {
  const badge = $("verifyBadge");
  const expected = $("expectedInput").value;
  if (!expected.trim() || Object.keys(currentDigests).length === 0) {
    badge.className = "badge idle";
    badge.textContent = "Waiting";
    return;
  }
  const { state, matched } = matchExpectedDigest(currentDigests, expected);
  badge.className = `badge ${state}`;
  badge.textContent = state === "match" ? `MATCH (${matched.join(", ")})` : "MISMATCH";
}

function setHashMode(mode) {
  hashMode = mode;
  $("modeFileBtn").classList.toggle("active", mode === "file");
  $("modeTextBtn").classList.toggle("active", mode === "text");
  $("filePanel").classList.toggle("hidden", mode !== "file");
  $("textPanel").classList.toggle("hidden", mode !== "text");
}

async function handleFileHash(file) {
  if (!file) return;
  $("fileInfo").textContent = `${file.name} (${formatBytes(file.size)})`;
  const bar = $("hashProgress");
  bar.classList.remove("hidden");
  bar.value = 0;
  try {
    currentDigests = await computeFileDigests(file, (done, total) => {
      bar.value = total > 0 ? Math.round((done * 100) / total) : 100;
    });
    bar.value = 100;
  } catch (err) {
    $("fileInfo").textContent = `Error: ${err.message}`;
    currentDigests = {};
  }
  renderDigests();
}

async function handleTextHash() {
  const txt = $("hashTextInput").value;
  if (!txt) {
    currentDigests = {};
  } else {
    currentDigests = await computeTextDigests(txt);
  }
  renderDigests();
}

function renderIdentifier() {
  const val = $("idInput").value;
  $("idLen").textContent = `${val.trim().length} chars`;
  const matches = identifyHashString(val);
  const tbody = $("idRows");
  tbody.replaceChildren();
  for (const m of matches) {
    const tr = document.createElement("tr");
    for (const field of [m.name, m.confidence, m.hashcat, m.john]) {
      const td = document.createElement("td");
      td.textContent = field;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  $("idDesc").textContent = matches[0] ? matches[0].desc : "";
}

function initCodecTab() {
  const sel = $("codecSelect");
  for (const spec of EXTENSION_CODECS) {
    const opt = document.createElement("option");
    opt.value = spec.id;
    opt.textContent = spec.label;
    sel.appendChild(opt);
  }

  const convert = () => {
    const txt = $("codecInput").value;
    const codecId = sel.value;
    const dir = $("codecDir").value;
    if (!txt) {
      $("codecOutput").value = "";
      $("codecStatus").textContent = "Waiting for input";
      return;
    }
    try {
      const res = transformCodec(txt, codecId, dir);
      $("codecOutput").value = res.output;
      $("codecStatus").textContent = `${codecId} (${dir}) • ${res.byteLength} B`;
    } catch (err) {
      $("codecOutput").value = "";
      $("codecStatus").textContent = err.message;
    }
  };

  const refreshHints = () => {
    const hints = detectLikelyEncodings($("codecInput").value).slice(0, 3);
    const bar = $("detectBar");
    const box = $("detectChips");
    box.replaceChildren();
    if (hints.length === 0) {
      bar.classList.add("hidden");
      return;
    }
    for (const cid of hints) {
      const btn = document.createElement("button");
      btn.className = "chip-btn";
      btn.textContent = cid;
      btn.addEventListener("click", () => {
        sel.value = cid;
        $("codecDir").value = "decode";
        convert();
      });
      box.appendChild(btn);
    }
    bar.classList.remove("hidden");
  };

  sel.addEventListener("change", () => {
    if (sel.value === "jwt_inspect") $("codecDir").value = "decode";
    convert();
  });
  $("codecDir").addEventListener("change", convert);
  $("codecInput").addEventListener("input", () => {
    refreshHints();
    convert();
  });
  $("codecSwapBtn").addEventListener("click", () => {
    const out = $("codecOutput").value;
    if (!out) return;
    $("codecDir").value = $("codecDir").value === "encode" ? "decode" : "encode";
    $("codecInput").value = out;
    refreshHints();
    convert();
  });
  $("codecClearBtn").addEventListener("click", () => {
    $("codecInput").value = "";
    refreshHints();
    convert();
  });
  $("codecCopyBtn").addEventListener("click", () => {
    if ($("codecOutput").value) {
      navigator.clipboard.writeText($("codecOutput").value);
      $("codecStatus").textContent = "Copied output.";
    }
  });
  $("codecHashBtn").addEventListener("click", async () => {
    const out = $("codecOutput").value;
    if (!out) return;
    setHashMode("text");
    $("hashTextInput").value = out;
    switchTab("hash");
    await handleTextHash();
  });
}

function initPasswordTab() {
  const analyze = (val) => {
    const res = analyzePassword(val);
    $("pwBar").value = res.score;
    $("pwMeta").textContent = `${res.length} chars • Pool ${res.poolSize} • ${res.crackTime}`;
    $("pwWarn").textContent = res.warning;
    const badge = $("pwRating");
    if (!val) {
      badge.className = "badge idle";
      badge.textContent = "Waiting";
      return;
    }
    badge.textContent = `${res.rating} (${res.entropyBits} bits)`;
    badge.className = res.entropyBits >= 75 ? "badge match" : res.entropyBits >= 45 ? "badge idle" : "badge mismatch";
  };

  const generate = () => {
    const mode = $("pwMode").value;
    let secret = "";
    try {
      if (mode === "passphrase") {
        secret = generatePassphrase({ wordCount: Math.max(3, Math.min(12, Number($("pwLength").value) || 5)) });
      } else {
        secret = generatePassword({
          length: Math.max(4, Math.min(128, Number($("pwLength").value) || 20)),
          upper: $("pwUpper").checked,
          lower: $("pwLower").checked,
          digits: $("pwDigits").checked,
          symbols: $("pwSymbols").checked,
          excludeAmbiguous: $("pwNoAmb").checked,
        });
      }
      $("pwOutput").value = secret;
      $("pwCheckInput").value = secret;
      analyze(secret);
    } catch (err) {
      $("pwWarn").textContent = err.message;
    }
  };

  $("pwMode").addEventListener("change", () => {
    const isPhrase = $("pwMode").value === "passphrase";
    $("pwFlags").classList.toggle("hidden", isPhrase);
    $("pwLength").value = isPhrase ? "5" : "20";
    generate();
  });
  $("pwGenBtn").addEventListener("click", generate);
  $("pwCopyBtn").addEventListener("click", () => {
    if ($("pwOutput").value) navigator.clipboard.writeText($("pwOutput").value);
  });
  $("pwCheckInput").addEventListener("input", () => analyze($("pwCheckInput").value));
  $("pwShowCb").addEventListener("change", () => {
    $("pwCheckInput").type = $("pwShowCb").checked ? "text" : "password";
  });
  generate();
}

async function consumePendingContextAction() {
  if (!ext || !ext.storage) return;
  try {
    const res = await ext.storage.local.get(["pendingContextAction"]);
    const pending = res && res.pendingContextAction;
    if (!pending || !pending.text) return;
    await ext.storage.local.remove(["pendingContextAction"]);
    if (Date.now() - (pending.createdAt || 0) > 60000) return;

    if (pending.action === "identify") {
      switchTab("identify");
      $("idInput").value = pending.text;
      renderIdentifier();
    } else if (pending.action === "decode") {
      switchTab("codec");
      $("codecInput").value = pending.text;
      $("codecInput").dispatchEvent(new Event("input"));
      const hints = detectLikelyEncodings(pending.text);
      if (hints.length > 0) {
        $("codecSelect").value = hints[0];
        $("codecDir").value = "decode";
        $("codecSelect").dispatchEvent(new Event("change"));
      }
    } else if (pending.action === "verify") {
      switchTab("hash");
      $("expectedInput").value = pending.text;
      updateVerifyBadge();
    } else {
      switchTab("hash");
      setHashMode("text");
      $("hashTextInput").value = pending.text;
      await handleTextHash();
    }
  } catch {}
}

document.addEventListener("DOMContentLoaded", async () => {
  const params = new URLSearchParams(location.search);
  const isFull = params.get("full") === "1";
  if (isFull) {
    document.body.classList.add("full-tab");
    $("openTabBtn").classList.add("hidden");
  }

  await initTheme();

  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.addEventListener("click", () => switchTab(b.dataset.tab));
  });

  $("openTabBtn").addEventListener("click", () => {
    if (ext && ext.tabs) {
      ext.tabs.create({ url: ext.runtime.getURL("popup.html?full=1") });
      window.close();
    }
  });

  $("modeFileBtn").addEventListener("click", () => setHashMode("file"));
  $("modeTextBtn").addEventListener("click", () => {
    setHashMode("text");
    handleTextHash();
  });
  $("uppercaseCb").addEventListener("change", renderDigests);
  $("hashTextInput").addEventListener("input", handleTextHash);
  $("expectedInput").addEventListener("input", updateVerifyBadge);

  $("pickFileBtn").addEventListener("click", () => {
    // Opening a native OS file picker inside an extension popup closes the popup;
    // open full-tab view automatically when inside the popup unless already full-tab.
    if (!isFull && !params.get("context") && ext && ext.tabs) {
      ext.tabs.create({ url: ext.runtime.getURL("popup.html?full=1") });
      window.close();
      return;
    }
    $("fileInput").click();
  });
  $("fileInput").addEventListener("change", (e) => handleFileHash(e.target.files[0]));

  const dz = $("dropZone");
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("drag-active");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("drag-active"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("drag-active");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFileHash(e.dataTransfer.files[0]);
    }
  });

  const SAMPLES = {
    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    md5: "d41d8cd98f00b204e9800998ecf8427e",
    bcrypt: "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
    sha512crypt: "$6$saltsalt$0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnop",
  };
  document.querySelectorAll("[data-sample-id]").forEach((b) => {
    b.addEventListener("click", () => {
      $("idInput").value = SAMPLES[b.dataset.sampleId] || "";
      renderIdentifier();
    });
  });
  $("idInput").addEventListener("input", renderIdentifier);
  $("idClearBtn").addEventListener("click", () => {
    $("idInput").value = "";
    renderIdentifier();
  });

  initCodecTab();
  initPasswordTab();
  renderDigests();
  await consumePendingContextAction();
});
