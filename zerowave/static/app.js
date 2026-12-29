// ZeroWave SOC Console — frontend logic.
// Connects to WS /ws/alarms with HTTP polling fallback.

const API = "/api/v1";
let ws = null;
let reconnectTimer = null;
let alarms = [];
let approvals = [];
let status = {};
let pollInterval = null;

// DOM elements
const els = {
  tierBadge: document.getElementById("tierBadge"),
  cbBadge: document.getElementById("cbBadge"),
  shadowBadge: document.getElementById("shadowBadge"),
  auditBadge: document.getElementById("auditBadge"),
  tenantSelect: document.getElementById("tenantSelect"),
  shadowToggle: document.getElementById("shadowToggle"),
  alarmsFeed: document.getElementById("alarmsFeed"),
  approvalsFeed: document.getElementById("approvalsFeed"),
  statusView: document.getElementById("statusView"),
  alarmCount: document.getElementById("alarmCount"),
  approvalCount: document.getElementById("approvalCount"),
  kvShadow: document.getElementById("kvShadow"),
  kvMaxFreeze: document.getElementById("kvMaxFreeze"),
  kvLeases: document.getElementById("kvLeases"),
  kvFreezes: document.getElementById("kvFreezes"),
  kvPending: document.getElementById("kvPending"),
  kvAllowlist: document.getElementById("kvAllowlist"),
  simStatus: document.getElementById("simStatus"),
};

function tierClass(tier) {
  return "tier-" + (tier || "GREEN").toLowerCase();
}

function cbClass(open) {
  return open ? "cb-open" : "cb-closed";
}

function shadowClass(on) {
  return on ? "shadow-on" : "shadow-off";
}

function auditClass(ok) {
  return ok ? "audit-ok" : "audit-bad";
}

function render() {
  // Tier badge
  const latestTier = alarms.length ? alarms[0].tier : "GREEN";
  els.tierBadge.textContent = latestTier;
  els.tierBadge.className = "pill " + tierClass(latestTier);

  // Circuit breaker
  const cbOpen = status.circuit_breaker_open === true || status.active_freezes >= (status.max_freeze_accounts || 5);
  els.cbBadge.textContent = cbOpen ? "OPEN" : "CLOSED";
  els.cbBadge.className = "pill " + cbClass(cbOpen);

  // Shadow mode
  const shadowOn = status.shadow_mode === true;
  els.shadowBadge.textContent = shadowOn ? "ON" : "OFF";
  els.shadowBadge.className = "pill " + shadowClass(shadowOn);
  els.shadowToggle.checked = shadowOn;

  // Audit badge
  els.auditBadge.textContent = status.audit_verified === false ? "BROKEN" : "VERIFIED";
  els.auditBadge.className = "pill " + auditClass(status.audit_verified !== false);

  // KV status
  if (els.kvShadow) els.kvShadow.textContent = shadowOn ? "true" : "false";
  if (els.kvMaxFreeze) els.kvMaxFreeze.textContent = status.max_freeze_accounts ?? "-";
  if (els.kvLeases) els.kvLeases.textContent = status.active_leases ?? "-";
  if (els.kvFreezes) els.kvFreezes.textContent = status.active_freezes ?? "-";
  if (els.kvPending) els.kvPending.textContent = status.pending_approvals ?? "-";
  if (els.kvAllowlist) els.kvAllowlist.textContent = status.allowlist_count ?? "-";

  // Alarms feed
  if (alarms.length === 0) {
    els.alarmsFeed.innerHTML = '<div class="empty">No alarms yet.</div>';
  } else {
    const rows = alarms.slice(0, 50).map(a => `
      <tr>
        <td><span class="tier-cell ${tierClass(a.tail ? a.tail.tier : a.tier || 'GREEN')}">${a.tail ? a.tail.tier : a.tier || "GREEN"}</span></td>
        <td>${a.event_id || "?"}</td>
        <td>${(a.confidence_score ?? 0).toFixed(2)}</td>
        <td>${a.explanation ? a.explanation.split("\n")[0] : ""}</td>
        <td>${a.snapshot_id ? `<button class="btn-rollback" onclick="rollbackSnapshot('${a.snapshot_id}')">Rollback</button>` : "—"}</td>
      </tr>
    `).join("");
    els.alarmsFeed.innerHTML = `
      <table>
        <thead><tr><th>Tier</th><th>Event</th><th>Conf</th><th>Summary</th><th>Action</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  }
  if (els.alarmCount) els.alarmCount.textContent = alarms.length;

  // Approvals feed
  if (approvals.length === 0) {
    els.approvalsFeed.innerHTML = '<div class="empty">None pending.</div>';
  } else {
    const rows = approvals.map(a => `
      <tr>
        <td>${a.action_type || "?"}</td>
        <td>${a.target || "?"}</td>
        <td>
          <button class="btn-approve" onclick="decideApproval('${a.approval_id}', 'approve')">Approve</button>
          <button class="btn-reject" onclick="decideApproval('${a.approval_id}', 'reject')">Reject</button>
        </td>
      </tr>
    `).join("");
    els.approvalsFeed.innerHTML = `
      <table>
        <thead><tr><th>Action</th><th>Target</th><th>Decision</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  }
  if (els.approvalCount) els.approvalCount.textContent = approvals.length;
}

async function fetchStatus() {
  try {
    const resp = await fetch(`${API}/status`);
    status = await resp.json();
    // Also fetch audit verify
    const auditResp = await fetch(`${API}/audit/verify`);
    const audit = await auditResp.json();
    status.audit_verified = audit.verified;
    render();
  } catch (e) {
    console.error("status fetch failed", e);
  }
}

async function fetchApprovals() {
  try {
    const resp = await fetch(`${API}/approvals`);
    approvals = await resp.json();
    // Filter to pending only
    approvals = approvals.filter(a => a.status === "PENDING_APPROVAL");
    render();
  } catch (e) {
    console.error("approvals fetch failed", e);
  }
}

function connectWs() {
  const protocol = location.protocol === "https:" ? "wss:" : "ws:";
  const wsUrl = `${protocol}//${location.host}${API.replace("/api/v1", "")}/ws/alarms`;
  ws = new WebSocket(wsUrl);
  ws.onopen = () => {
    console.log("ws connected");
    reconnectTimer = null;
  };
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.type === "alarm") {
        alarms.unshift(msg.data);
        if (alarms.length > 200) alarms.pop();
        render();
      }
    } catch (e) {
      console.error("ws message parse error", e);
    }
  };
  ws.onclose = () => {
    ws = null;
    if (!reconnectTimer) {
      reconnectTimer = setTimeout(connectWs, 3000);
    }
  };
  ws.onerror = () => {
    ws.close();
  };
}

async function pollLoop() {
  await Promise.all([fetchStatus(), fetchApprovals()]);
}

async function init() {
  // Try WebSocket, fall back to polling
  try {
    connectWs();
  } catch (e) {
    console.log("websocket unavailable, polling only");
  }
  pollInterval = setInterval(pollLoop, 3000);
  pollLoop();

  // Shadow toggle
  els.shadowToggle.addEventListener("change", async () => {
    const enable = els.shadowToggle.checked;
    try {
      await fetch(`${API}/config/shadow-mode/${enable}`, { method: "POST" });
    } catch (e) {
      console.error("shadow toggle failed", e);
      els.shadowToggle.checked = !enable;
    }
  });

  // Expire TTL
  document.getElementById("btnExpireTTL").addEventListener("click", async () => {
    try {
      const resp = await fetch(`${API}/maintenance/expire-ttl`, { method: "POST" });
      const result = await resp.json();
      els.simStatus.textContent = `TTL expired: ${result.expired_leases} leases`;
      setTimeout(() => { els.simStatus.textContent = ""; }, 3000);
      await pollLoop();
    } catch (e) {
      console.error("expire ttl failed", e);
    }
  });

  // Refresh
  document.getElementById("btnRefresh").addEventListener("click", pollLoop);

  // Simulator buttons
  document.querySelectorAll(".sim-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const sim = btn.dataset.sim;
      els.simStatus.textContent = "Running " + sim + "...";
      els.simStatus.className = "sim-status sim-running";
      try {
        const resp = await fetch(`${API}/telemetry`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ events: buildSimEvents(sim) }),
        });
        const result = await resp.json();
        els.simStatus.textContent = `Sim ${sim}: ${result.processed} events processed`;
        setTimeout(() => { els.simStatus.textContent = ""; els.simStatus.className = "sim-status"; }, 3000);
        await pollLoop();
      } catch (e) {
        console.error("simulator failed", e);
        els.simStatus.textContent = "Sim failed";
      }
    });
  });
}

function buildSimEvents(kind) {
  const now = new Date().toISOString();
  const base = {
    timestamp: now,
    is_off_hours: true,
    approval_trail_present: false,
    reconciliation_match: false,
  };
  if (kind === "normal") {
    return Array.from({ length: 5 }, (_, i) => ({
      ...base,
      event_id: `sim-normal-${i}`,
      source_ip: "203.0.113.10",
      endpoint: "/payroll/v1/salary-credit",
      status_code: 200,
      amount: 45000,
      is_off_hours: false,
      is_admin_action: false,
      role_changed: false,
      asn: "AS12345-BANK",
      failed_auth_count: 0,
      approval_trail_present: true,
      reconciliation_match: true,
    }));
  }
  if (kind === "tremor") {
    return [
      { ...base, event_id: "sim-tremor-1", source_ip: "198.51.100.99", endpoint: "/api/v1/transfer", status_code: 200, amount: 1, is_off_hours: true, asn: null, bot_signature: "botnet-alpha", failed_auth_count: 0 },
      { ...base, event_id: "sim-tremor-2", source_ip: "198.51.100.99", endpoint: "/admin/v1/role", status_code: 200, amount: 100, is_off_hours: true, is_admin_action: true, role_changed: true, asn: null },
    ];
  }
  if (kind === "attack") {
    const events = [];
    for (let i = 0; i < 8; i++) {
      events.push({ ...base, event_id: `sim-attack-probe-${i}`, source_ip: "10.0.0.99", endpoint: "/corporate/portal/login", status_code: 401, is_off_hours: true, asn: null, bot_signature: "botnet-x", failed_auth_count: 8 });
    }
    for (let i = 0; i < 4; i++) {
      events.push({ ...base, event_id: `sim-attack-rupee-${i}`, source_ip: "10.0.0.99", endpoint: "/api/v1/transfer", status_code: 200, amount: 1, is_off_hours: true, asn: null, failed_auth_count: 0 });
    }
    events.push({ ...base, event_id: "sim-attack-admin", source_ip: "10.0.0.99", endpoint: "/admin/v1/role", status_code: 200, amount: 100000, is_off_hours: true, is_admin_action: true, role_changed: true, account_id: "acct-victim", user_id: "attacker-admin", asn: null, bot_signature: "botnet-x", failed_auth_count: 9 });
    return events;
  }
  return [];
}

async function decideApproval(approvalId, decision) {
  try {
    const resp = await fetch(`${API}/approvals/${approvalId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision, decided_by: "soc-operator" }),
    });
    const result = await resp.json();
    if (result.executed) {
      els.simStatus.textContent = `Approval ${decision}d`;
      setTimeout(() => { els.simStatus.textContent = ""; }, 2000);
    }
    await pollLoop();
  } catch (e) {
    console.error("decision failed", e);
  }
}

async function rollbackSnapshot(snapshotId) {
  try {
    const resp = await fetch(`${API}/rollback/${snapshotId}`, { method: "POST" });
    const result = await resp.json();
    els.simStatus.textContent = `Rolled back ${result.actions_reverted} actions`;
    setTimeout(() => { els.simStatus.textContent = ""; }, 2000);
    await pollLoop();
  } catch (e) {
    console.error("rollback failed", e);
  }
}

init();
