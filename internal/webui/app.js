let currentState = null;
let pairTimer = null;
let phasesDone = 0;
let activeJob = null;
let lastRetryableIds = [];
let pendingConfirmAction = null;
const selectedIds = new Set();

async function api(path, body) {
  const t0 = performance.now();
  const res = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = {};
  try { data = await res.json(); } catch {}
  if (!res.ok) throw new Error(data.error || `Failed (${res.status})`);
  data._rttMs = Math.round(performance.now() - t0);
  return data;
}

function setWhisper(msg, isError = false) {
  const n = document.getElementById("live-feed");
  n.textContent = msg;
  n.classList.toggle("err", isError);
}

function formatAlg(raw) {
  const m = {
    "ssh-rsa": "RSA", "rsa-2048": "RSA-2048", "rsa-4096": "RSA-4096",
    "ssh-ed25519": "Ed25519", "eddsa": "Ed25519", "ed25519": "Ed25519",
    "ecdsa-p256": "ECDSA P-256", "ecdsa-256": "ECDSA P-256", "es256": "ES256 (P-256)",
    "ecdsa-p384": "ECDSA P-384", "ecdsa-384": "ECDSA P-384", "es384": "ECDSA-384", "ecdsa-p521": "ECDSA-521", "es512": "ECDSA-521",
    "ecdsa-sha2-nistp256": "ECDSA P-256", "ecdsa-sha2-nistp384": "ECDSA P-384", "ecdsa-sha2-nistp521": "ECDSA P-521",
    "dsa": "DSA", "ssh-dss": "DSA", "dh-deprecated": "Weak DH", "ec-pairing": "EC Pairing", "ecdh-p256": "ECDH P-256",
    "wireguard": "WireGuard", "wireguard-psk256": "WG-PSK",
    "aes-256-gcm": "AES-GCM", "aes-256-cbc": "AES-CBC", "aes-128-gcm": "AES-128", "aes-128-cbc": "AES-128-CBC",
    "xchacha20-poly1305": "XChaCha20", "hs256": "HMAC-256", "hs384": "HMAC-384", "hs512": "HMAC-512", "rs256": "RS256",
    "x25519": "X25519", "x25519mlkem768": "PQ-Hybrid", "mlkem768x25519-sha256": "PQ-Hybrid",
    "sntrup761x25519-sha512": "PQ-Hybrid", "sntrup761x25519-sha512@openssh.com": "PQ-Hybrid",
    "ml-dsa-65": "ML-DSA-65", "ml-dsa-87": "ML-DSA-87", "ml-dsa-65-ssh": "ML-DSA-65",
    "sha1": "SHA-1", "sha-1": "SHA-1", "md5": "MD5",
    "age-x25519": "Age-X25519", "age-x25519-pq": "Age-PQ", "fernet": "Fernet",
  };
  return m[(raw || "").toLowerCase()] || raw;
}

function assetLabel(a) {
  return a?.metadata?.label || a?.name || "";
}

function formatScope(scope) {
  if (scope.startsWith("host:")) return scope.slice(5);
  if (scope.startsWith("repo:")) return scope.slice(5);
  if (scope.startsWith("tls:")) return scope.slice(4);
  if (scope.startsWith("broker:")) return scope.slice(7).replace(/^./, (c) => c.toUpperCase());
  return scope;
}

function canRotateAsset(a, hint) {
  if (hint) return !!hint.automated;
  return a.readiness === "hot-swap" || a.readiness === "api-rotate" || a.readiness === "config-swap";
}

function makeSimpleRow(name, right, cls, title) {
  const r = document.createElement("div");
  r.className = "row";
  if (title) r.title = title;
  const l = document.createElement("span");
  l.className = "row-name";
  l.textContent = name;
  const v = document.createElement("span");
  v.className = `row-alg ${cls}`;
  v.textContent = right;
  r.append(l, v);
  return r;
}

function updateSelectionBar() {
  const bar = document.getElementById("sel-bar");
  const n = selectedIds.size;
  bar.classList.toggle("hidden", n === 0);
  if (n > 0) {
    document.getElementById("sel-count").textContent = `${n} selected`;
    document.getElementById("btn-sel-go").textContent = `Rotate ${n}`;
  }
}

function renderGroupedList(container, items, byAsset, forceRefresh) {
  const groups = new Map();
  for (const a of items) {
    if (!groups.has(a.scope)) groups.set(a.scope, []);
    groups.get(a.scope).push(a);
  }
  const nodes = [];
  for (const [scope, list] of groups.entries()) {
    const rot = list.filter((a) => canRotateAsset(a, byAsset[a.id]));
    const hdr = document.createElement("div");
    hdr.className = "group-hdr";
    const lbl = document.createElement("span");
    lbl.textContent = formatScope(scope);
    hdr.append(lbl);
    if (rot.length >= 2) {
      const allSel = rot.every((a) => selectedIds.has(a.id));
      const selBtn = document.createElement("button");
      selBtn.className = "row-act";
      selBtn.textContent = allSel ? "Deselect" : `Select all (${rot.length})`;
      selBtn.onclick = () => {
        for (const a of rot) {
          if (allSel) selectedIds.delete(a.id);
          else selectedIds.add(a.id);
        }
        updateSelectionBar();
        if (currentState) render(currentState);
      };
      hdr.append(selBtn);
    }
    nodes.push(hdr);

    for (const a of list) {
      const hint = byAsset[a.id];
      const rotatable = canRotateAsset(a, hint);
      const r = document.createElement("div");
      r.className = "row";
      r.title = `${a.name}\n${a.scope} · ${a.slot} · ${a.connector}\n${a.location}`;

      const left = document.createElement("div");
      left.className = "row-left";
      if (rotatable) {
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = selectedIds.has(a.id);
        cb.onchange = () => {
          if (cb.checked) selectedIds.add(a.id);
          else selectedIds.delete(a.id);
          updateSelectionBar();
        };
        left.append(cb);
      }
      const nameEl = document.createElement("span");
      nameEl.className = "row-name";
      nameEl.textContent = assetLabel(a);
      left.append(nameEl);

      const right = document.createElement("div");
      right.className = "row-right";
      const alg = document.createElement("span");
      if (!hint) {
        alg.className = "row-alg live";
        alg.textContent = formatAlg(a.currentAlg);
      } else {
        alg.className = `row-alg ${hint.automated ? "ember" : "warn"}`;
        alg.textContent = `${formatAlg(a.currentAlg)} → ${formatAlg(hint.targetAlg)}`;
      }
      right.append(alg);

      if (rotatable) {
        const act = document.createElement("button");
        act.className = "row-act";
        act.textContent = forceRefresh ? "Refresh" : "Rotate";
        act.onclick = () => runTargetedSwap([a.id], false, forceRefresh);
        right.append(act);
      }
      r.append(left, right);
      nodes.push(r);
    }
  }
  container.replaceChildren(...nodes);
}

function renderReport(report, autoOpen = false) {
  const bucket = document.getElementById("bucket-report");
  if (!report) {
    bucket.classList.add("hidden");
    return;
  }
  bucket.classList.remove("hidden");
  if (autoOpen) bucket.open = true;
  const label = report.dryRun ? "dry run" : "rotated";
  const st = document.getElementById("report-state");
  st.textContent = report.failed > 0 ? `${label} · ${report.succeeded} ok · ${report.failed} failed` : `${label} · ${report.succeeded} passed`;
  st.className = `count ${report.failed > 0 ? "ember" : "live"}`;
  const rows = (report.results || [])
    .filter((r) => r.status !== "skipped")
    .map((r) => makeSimpleRow(
      r.assetName,
      r.status === "ok" ? `${formatAlg(r.beforeAlg)} → ${formatAlg(r.afterAlg)}` : (r.error || "failed"),
      r.status === "ok" ? "live" : "ember",
      !report.dryRun && r.newKeyId ? `${r.assetName}\nKey: ${r.newKeyId}\n${r.detail}` : (r.detail || r.error || "")
    ));
  document.getElementById("report-list").replaceChildren(...rows);
  if (lastRetryableIds.length > 0) {
    const retryWrap = document.createElement("div");
    retryWrap.style.paddingTop = "12px";
    const retryBtn = document.createElement("button");
    retryBtn.className = "cta-sm";
    retryBtn.textContent = `Retry ${lastRetryableIds.length} failed`;
    retryBtn.onclick = () => {
      const ids = [...lastRetryableIds];
      pendingConfirmAction = () => runTargetedSwap(ids, false, false);
      document.getElementById("confirm-text").textContent = `Retry ${ids.length} failed keys?`;
      document.getElementById("confirm-bar").classList.remove("hidden");
    };
    retryWrap.append(retryBtn);
    document.getElementById("report-list").append(retryWrap);
  }
}

function handleJobUpdate(job) {
  if (job && Array.isArray(job.failedAssetIds)) {
    lastRetryableIds = job.failedAssetIds;
  }
  const running = job && ["running", "backing_off", "awaiting_auth", "cancelling"].includes(job.status);
  activeJob = running ? job : null;
  const swapBtn = document.getElementById("btn-swap");
  if (running) {
    swapBtn.textContent = "Cancel";
    swapBtn.disabled = false;
    swapBtn.classList.add("neutral");
    if (job.currentMessage) setWhisper(job.currentMessage);
  }
  const drawer = document.getElementById("auth-drawer");
  const p = job?.activePrompt;
  if (running && job.status === "awaiting_auth" && p) {
    const step = p.totalSteps > 1 ? ` · ${p.stepIndex}/${p.totalSteps}` : "";
    const noun = p.mode === "token" ? "token" : "sign-in";
    document.getElementById("auth-title").textContent = `${p.displayName} ${noun}${step}`;
    document.getElementById("auth-desc").textContent = p.instructions || "";
    const link = document.getElementById("auth-link");
    link.textContent = `Open ${p.displayName} ↗`;
    link.href = p.url || "#";
    link.classList.toggle("hidden", !p.url);
    document.getElementById("auth-token").classList.toggle("hidden", p.mode !== "token");
    document.getElementById("btn-auth-submit").textContent = "Continue";
    document.getElementById("btn-auth-submit").disabled = false;
    document.getElementById("btn-auth-skip").disabled = false;
    drawer.classList.remove("hidden");
  } else {
    drawer.classList.add("hidden");
    document.getElementById("auth-token").value = "";
  }
}

function render(state) {
  currentState = state;
  const plan = state.plan || { totalAssets: 0, compliant: 0, automated: 0, manualBlocked: 0, byAsset: {}, primaryAction: {} };
  const primary = plan.primaryAction || { enabled: false, forceAll: false, danger: false };
  const byAsset = plan.byAsset || {};

  document.querySelectorAll(".tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.profile === state.selectedProfile);
  });

  const num = document.getElementById("hero-num");
  const cap = document.getElementById("hero-cap");
  if (plan.automated > 0) {
    num.textContent = String(plan.automated);
    num.className = "hero-num";
    cap.textContent = "to rotate";
  } else if (plan.manualBlocked > 0) {
    num.textContent = String(plan.manualBlocked);
    num.className = "hero-num warn";
    cap.textContent = "manual";
  } else {
    num.textContent = "✓";
    num.className = "hero-num live";
    cap.textContent = "all clear";
  }

  const pct = plan.totalAssets > 0 ? Math.round((plan.compliant / plan.totalAssets) * 100) : 100;
  const fill = document.getElementById("progress-fill");
  fill.style.width = `${pct}%`;
  fill.style.background = plan.automated === 0 && plan.manualBlocked === 0 ? "var(--live)" : "var(--ink)";

  const swapBtn = document.getElementById("btn-swap");
  swapBtn.textContent = plan.automated > 0 ? `Rotate ${plan.automated}` : (primary.enabled && primary.forceAll ? "Rotate all" : "Up to date");
  swapBtn.disabled = !primary.enabled;
  swapBtn.classList.toggle("neutral", !primary.danger);

  const readyItems = [];
  const manualItems = [];
  const okItems = [];
  for (const a of (state.assets || [])) {
    const hint = byAsset[a.id];
    if (!hint) okItems.push(a);
    else if (hint.automated) readyItems.push(a);
    else manualItems.push(a);
  }

  document.getElementById("count-ready").textContent = String(readyItems.length);
  document.getElementById("count-manual").textContent = String(manualItems.length);
  document.getElementById("count-compliant").textContent = String(okItems.length);
  renderGroupedList(document.getElementById("list-ready"), readyItems, byAsset, false);
  renderGroupedList(document.getElementById("list-manual"), manualItems, byAsset, false);
  renderGroupedList(document.getElementById("list-compliant"), okItems, byAsset, true);
  renderReport(state.lastReport, false);
  handleJobUpdate(state.activeJob);
  updateSelectionBar();

  const auditEl = document.getElementById("audit-state");
  auditEl.textContent = state.auditVerified ? "verified" : "invalid";
  auditEl.className = `count ${state.auditVerified ? "live" : "ember"}`;
  const recent = (state.recentAudit || []).slice().reverse().slice(0, 10);
  document.getElementById("audit-list").replaceChildren(...recent.map((e) =>
    makeSimpleRow(`#${e.seq} ${e.action}${e.phase ? " · " + e.phase : ""}`, e.afterAlg ? `${e.beforeAlg} → ${e.afterAlg}` : e.status, "dim", e.detail || "")
  ));
}

function connectStream() {
  const dot = document.getElementById("live-dot");
  const es = new EventSource("/api/v1/stream");
  es.addEventListener("state_sync", (ev) => {
    dot.classList.add("live");
    render(JSON.parse(ev.data).data);
  });
  es.addEventListener("device_paired", (ev) => {
    const dev = JSON.parse(ev.data).data;
    closePairDrawer();
    setWhisper(`${dev.name} paired`);
  });
  es.addEventListener("swap_phase", (ev) => {
    const p = JSON.parse(ev.data).data;
    phasesDone++;
    const expected = Math.max(1, (currentState?.plan?.automated || 1) * 3);
    const fill = document.getElementById("progress-fill");
    fill.style.width = `${Math.min(98, Math.round((phasesDone / expected) * 100))}%`;
    fill.style.background = "var(--ember)";
    setWhisper(`${p.phase} · ${p.assetName}`);
  });
  es.addEventListener("job_update", (ev) => {
    handleJobUpdate(JSON.parse(ev.data).data);
  });
  es.addEventListener("swap_complete", (ev) => {
    phasesDone = 0;
    handleJobUpdate(null);
    const r = JSON.parse(ev.data).data;
    if (!r.dryRun) selectedIds.clear();
    updateSelectionBar();
    renderReport(r, true);
    const prefix = r.dryRun ? "Dry run" : "Rotated";
    setWhisper(r.failed === 0 ? `${prefix} · ${r.succeeded} passed` : `${prefix} · ${r.succeeded} ok · ${r.failed} failed`, r.failed > 0);
  });
  es.onerror = async () => {
    dot.classList.remove("live");
    try {
      const r = await fetch("/api/v1/health");
      if (r.status === 401) setWhisper("Session locked — open the tokenized URL printed by obex serve", true);
    } catch {}
  };
}

function closePairDrawer() {
  document.getElementById("pair-drawer").classList.add("hidden");
  if (pairTimer) { clearInterval(pairTimer); pairTimer = null; }
}

document.querySelectorAll(".tab").forEach((btn) => {
  btn.onclick = async () => {
    document.getElementById("confirm-bar").classList.add("hidden");
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b === btn));
    try {
      await api("/api/v1/profile/select", { profile: btn.dataset.profile });
      setWhisper(`Synced · ${btn.textContent}`);
    } catch (e) { setWhisper(e.message, true); }
  };
});

async function runSwap(dryRun) {
  const primary = currentState?.plan?.primaryAction;
  if (!primary?.enabled) return;
  phasesDone = 0;
  document.getElementById("confirm-bar").classList.add("hidden");
  setWhisper(dryRun ? "Running dry run…" : "Rotating…");
  try {
    await api("/api/v1/swap", { profile: currentState.selectedProfile, dryRun, async: true, forceAll: primary.forceAll });
  } catch (e) { setWhisper(e.message, true); }
}

async function runTargetedSwap(ids, dryRun, forceAll) {
  if (!ids.length || !currentState) return;
  phasesDone = 0;
  setWhisper(dryRun ? `Dry run (${ids.length})…` : `Rotating ${ids.length}…`);
  try {
    await api("/api/v1/swap", { profile: currentState.selectedProfile, dryRun, async: true, forceAll, assetIds: ids });
  } catch (e) { setWhisper(e.message, true); }
}

async function cancelActiveJob() {
  if (!activeJob) return;
  try { await api(`/api/v1/jobs/${activeJob.id}/cancel`, {}); } catch (e) { setWhisper(e.message, true); }
}

document.getElementById("btn-swap").onclick = () => {
  if (activeJob) { cancelActiveJob(); return; }
  if (!currentState?.plan?.primaryAction?.enabled) return;
  pendingConfirmAction = () => runSwap(false);
  document.getElementById("confirm-text").textContent = `Rotate for ${currentState.selectedProfile}?`;
  document.getElementById("confirm-bar").classList.remove("hidden");
};
document.getElementById("btn-auth-submit").onclick = async () => {
  const p = activeJob?.activePrompt;
  if (!p) return;
  const tok = document.getElementById("auth-token").value.trim();
  if (p.mode === "token" && !tok) return;
  const subBtn = document.getElementById("btn-auth-submit");
  const skipBtn = document.getElementById("btn-auth-skip");
  subBtn.disabled = true;
  skipBtn.disabled = true;
  try { await api(`/api/v1/jobs/${activeJob.id}/auth`, { connector: p.connector, token: tok, skip: false }); }
  catch (e) {
    subBtn.disabled = false;
    skipBtn.disabled = false;
    setWhisper(e.message, true);
  }
};
document.getElementById("btn-auth-skip").onclick = async () => {
  const p = activeJob?.activePrompt;
  if (!p) return;
  const subBtn = document.getElementById("btn-auth-submit");
  const skipBtn = document.getElementById("btn-auth-skip");
  subBtn.disabled = true;
  skipBtn.disabled = true;
  try { await api(`/api/v1/jobs/${activeJob.id}/auth`, { connector: p.connector, skip: true }); }
  catch (e) {
    subBtn.disabled = false;
    skipBtn.disabled = false;
    setWhisper(e.message, true);
  }
};
document.getElementById("btn-auth-cancel").onclick = cancelActiveJob;
document.getElementById("btn-confirm-cancel").onclick = () => {
  pendingConfirmAction = null;
  document.getElementById("confirm-bar").classList.add("hidden");
};
document.getElementById("btn-confirm-go").onclick = () => {
  const fn = pendingConfirmAction || (() => runSwap(false));
  pendingConfirmAction = null;
  fn();
};
document.getElementById("btn-sim").onclick = () => runSwap(true);

document.getElementById("btn-sel-clear").onclick = () => {
  selectedIds.clear();
  updateSelectionBar();
  if (currentState) render(currentState);
};
document.getElementById("btn-sel-dry").onclick = () => {
  const byAsset = currentState?.plan?.byAsset || {};
  const forceAll = [...selectedIds].every((id) => !byAsset[id]);
  runTargetedSwap([...selectedIds], true, forceAll);
};
document.getElementById("btn-sel-go").onclick = () => {
  const byAsset = currentState?.plan?.byAsset || {};
  const forceAll = [...selectedIds].every((id) => !byAsset[id]);
  runTargetedSwap([...selectedIds], false, forceAll);
};

document.getElementById("btn-scan").onclick = async () => {
  setWhisper("Discovering fleet…");
  try {
    const res = await api("/api/v1/scan", { auto: true });
    setWhisper(`Discovered ${res.total} assets`);
  } catch (e) { setWhisper(e.message, true); }
};

document.getElementById("btn-pair").onclick = async () => {
  try {
    const res = await api("/api/v1/pair/create", {});
    document.getElementById("pair-uri").textContent = res.uri;
    document.getElementById("pair-drawer").classList.remove("hidden");
    let remaining = res.ttlSeconds || 300;
    const cd = document.getElementById("pair-countdown");
    const tick = () => {
      cd.textContent = `${String(Math.floor(remaining / 60)).padStart(2, "0")}:${String(remaining % 60).padStart(2, "0")}`;
      if (remaining <= 0) closePairDrawer();
      remaining--;
    };
    if (pairTimer) clearInterval(pairTimer);
    tick();
    pairTimer = setInterval(tick, 1000);
  } catch (e) { setWhisper(e.message, true); }
};

document.getElementById("btn-pair-copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(document.getElementById("pair-uri").textContent);
    setWhisper("Copied");
  } catch { setWhisper("Copy failed", true); }
};
document.getElementById("btn-pair-close").onclick = closePairDrawer;

connectStream();
