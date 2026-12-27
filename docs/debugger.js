(function () {
  "use strict";

  const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
  const MAX_RENDERED_FRAMES = 500;
  const DEFAULT_FETCH_TIMEOUT_MS = 30000;

  const state = {
    bridgeUrl: "",
    token: "",
    sessionId: null,
    eventSource: null,
    frames: [],
    selectedSeq: null,
    discoveredTools: [],
    lastFuzzReport: null,
    nextRpcId: 100,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function setStatus(id, message, level) {
    const node = el(id);
    if (!node) return;
    node.textContent = String(message);
    node.className = "status-bar" + (level ? " " + level : "");
  }

  function validateLoopbackUrl(rawUrl) {
    let parsed;
    try {
      parsed = new URL(String(rawUrl || "").trim());
    } catch (_err) {
      throw new Error("Invalid bridge URL.");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("Bridge URL must use http:// or https://.");
    }
    if (!LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
      throw new Error("Only loopback bridge hosts (127.0.0.1, localhost, [::1]) are permitted.");
    }
    return parsed.origin;
  }

  function authHeaders() {
    const headers = { "Content-Type": "application/json" };
    if (state.token) {
      headers["X-MCP-Bridge-Token"] = state.token;
    }
    return headers;
  }

  function parseSafeInt(rawValue, fallback, min, max) {
    const parsed = Number.parseInt(rawValue, 10);
    if (!Number.isFinite(parsed)) return fallback;
    let result = parsed;
    if (typeof min === "number" && result < min) result = min;
    if (typeof max === "number" && result > max) result = max;
    return result;
  }

  function parseSafeFloat(rawValue, fallback, min, max) {
    const parsed = Number.parseFloat(rawValue);
    if (!Number.isFinite(parsed)) return fallback;
    let result = parsed;
    if (typeof min === "number" && result < min) result = min;
    if (typeof max === "number" && result > max) result = max;
    return result;
  }

  function computeFuzzTimeoutMs(maxCases, timeoutPerCase) {
    return Math.max(30000, Math.min(300000, Math.ceil(maxCases * timeoutPerCase * 1000) + 15000));
  }

  async function apiFetch(path, options) {
    if (!state.bridgeUrl) {
      throw new Error("Bridge is not connected.");
    }
    const opts = Object.assign({}, options || {});
    const timeoutMs = (typeof opts.timeoutMs === "number" && Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0)
      ? opts.timeoutMs
      : DEFAULT_FETCH_TIMEOUT_MS;
    delete opts.timeoutMs;
    opts.headers = Object.assign(authHeaders(), opts.headers || {});
    const controller = new AbortController();
    const externalSignal = opts.signal;
    let timedOut = false;
    let onExternalAbort = null;
    if (externalSignal) {
      if (externalSignal.aborted) {
        controller.abort(externalSignal.reason);
      } else {
        onExternalAbort = function () { controller.abort(externalSignal.reason); };
        externalSignal.addEventListener("abort", onExternalAbort, { once: true });
      }
    }
    opts.signal = controller.signal;
    const timerId = setTimeout(function () {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    let resp;
    let text;
    try {
      resp = await fetch(state.bridgeUrl + path, opts);
      text = await resp.text();
    } catch (err) {
      if (timedOut) {
        throw new Error("Request timed out after " + (timeoutMs / 1000) + "s.");
      }
      throw err;
    } finally {
      clearTimeout(timerId);
      if (externalSignal && onExternalAbort) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
    }
    let data = null;
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_err) {
      data = { raw: text };
    }
    if (!resp.ok) {
      const msg = (data && data.error) ? data.error : ("HTTP " + resp.status);
      throw new Error(String(msg));
    }
    return data;
  }

  function updateButtons() {
    const connected = Boolean(state.bridgeUrl && state.token);
    const activeSession = Boolean(connected && state.sessionId);
    el("btn-disconnect-bridge").disabled = !connected;
    el("btn-start-session").disabled = !connected;
    el("btn-stop-session").disabled = !activeSession;
    el("btn-send-rpc").disabled = !activeSession;
    el("btn-refresh-trace").disabled = !activeSession;
    el("btn-export-trace").disabled = !activeSession && state.frames.length === 0;
    el("btn-run-fuzz").disabled = !connected;
    el("btn-export-fuzz").disabled = !state.lastFuzzReport;
  }

  function downloadJson(filename, obj) {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function summarizeFrame(frame) {
    const payload = frame && frame.payload;
    if (!payload || typeof payload !== "object") return "(empty)";
    const corr = frame && typeof frame.correlation === "string"
      ? frame.correlation.toLowerCase()
      : "";
    const tag = corr === "stale"
      ? "[stale" + (frame.expected_id !== undefined ? " != #" + String(frame.expected_id) : "") + "] "
      : corr === "unsolicited"
        ? "[unsolicited] "
        : "";
    if (typeof payload.method === "string") {
      return tag + payload.method + (payload.id !== undefined ? " #" + payload.id : " (notif)");
    }
    if (payload.event) return tag + "event: " + String(payload.event);
    if (payload.error) {
      if (typeof payload.error === "object" && payload.error.message) {
        return tag + "error: " + String(payload.error.message);
      }
      return tag + "error: " + String(payload.error);
    }
    if ("result" in payload) {
      return tag + "result" + (payload.id !== undefined ? " #" + payload.id : "");
    }
    return tag + "frame";
  }

  function appendFrame(frame) {
    if (!frame || typeof frame !== "object") return;
    if (typeof frame.seq === "number" && state.frames.some(function (f) { return f.seq === frame.seq && f.session_id === frame.session_id; })) {
      return;
    }
    const normalized = Object.assign({}, frame);
    if (typeof normalized.seq !== "number") {
      normalized.seq = state.frames.length + 1;
    }
    state.frames.push(normalized);
    if (state.frames.length > MAX_RENDERED_FRAMES) {
      state.frames.splice(0, state.frames.length - MAX_RENDERED_FRAMES);
    }
    renderTimeline();
  }

  function renderTimeline() {
    const container = el("timeline-list");
    container.textContent = "";

    if (!state.frames.length) {
      const empty = document.createElement("div");
      empty.className = "status-bar status-bar-inset";
      empty.textContent = "Waiting for JSON-RPC frames...";
      container.appendChild(empty);
      return;
    }

    const fragment = document.createDocumentFragment();
    state.frames.forEach(function (frame, idx) {
      const row = document.createElement("div");
      const key = frame.seq !== undefined ? frame.seq : idx;
      row.className = "timeline-row" + (state.selectedSeq === key ? " selected" : "");

      const seqSpan = document.createElement("span");
      seqSpan.textContent = "#" + String(key);

      const dirSpan = document.createElement("span");
      const direction = String(frame.direction || "event").toLowerCase();
      const allowedDirs = new Set(["outbound", "inbound", "error", "event"]);
      const safeDir = allowedDirs.has(direction) ? direction : "event";
      const corr = typeof frame.correlation === "string" ? frame.correlation.toLowerCase() : "";
      dirSpan.className = "dir-badge dir-" + safeDir;
      dirSpan.textContent = corr === "stale"
        ? "STALE"
        : corr === "unsolicited"
          ? "UNSOL"
          : safeDir === "outbound"
            ? "OUT"
            : safeDir === "inbound"
              ? "IN"
              : safeDir === "error"
                ? "ERR"
                : "EVT";

      const summarySpan = document.createElement("span");
      summarySpan.textContent = summarizeFrame(frame);

      const latSpan = document.createElement("span");
      latSpan.textContent = (typeof frame.latency_ms === "number") ? (frame.latency_ms.toFixed(1) + " ms") : "—";

      row.appendChild(seqSpan);
      row.appendChild(dirSpan);
      row.appendChild(summarySpan);
      row.appendChild(latSpan);

      row.addEventListener("click", function () {
        state.selectedSeq = key;
        el("inspector-pre").textContent = JSON.stringify(frame, null, 2);
        renderTimeline();
      });

      fragment.appendChild(row);
    });
    container.appendChild(fragment);
  }

  function renderFuzzReport(report) {
    const counts = (report && report.counts) || {};
    el("kpi-total").textContent = String((report && report.total_cases) || 0);
    el("kpi-ok").textContent = String(counts.ok || 0);
    el("kpi-error").textContent = String(counts.error || 0);
    el("kpi-timeout").textContent = String(counts.timeout || 0);
    el("kpi-crash").textContent = String(counts.crash || 0);
    el("kpi-protocol").textContent = String(counts.protocol_error || 0);

    const tbody = el("fuzz-findings-body");
    tbody.textContent = "";

    const rows = (report && (report.findings || report.cases)) || [];
    if (!rows.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.textContent = "No findings or generated cases.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    const allowedStatuses = new Set(["ok", "error", "timeout", "crash", "protocol_error"]);
    const fragment = document.createDocumentFragment();
    rows.forEach(function (item) {
      const tr = document.createElement("tr");

      const tdId = document.createElement("td");
      tdId.textContent = String(item.case_id || "");

      const tdTool = document.createElement("td");
      tdTool.textContent = String(item.tool_name || "");

      const tdCat = document.createElement("td");
      tdCat.textContent = String(item.category || "");

      const tdStatus = document.createElement("td");
      const rawStatus = String(item.status || (report.dry_run ? "dry_run" : "ok")).toLowerCase();
      const pill = document.createElement("span");
      pill.className = "status-pill status-" + (allowedStatuses.has(rawStatus) ? rawStatus : "ok");
      pill.textContent = rawStatus;
      tdStatus.appendChild(pill);

      const tdCode = document.createElement("td");
      tdCode.textContent = (item.error_code !== null && item.error_code !== undefined) ? String(item.error_code) : "—";

      const tdLat = document.createElement("td");
      tdLat.textContent = (typeof item.latency_ms === "number") ? item.latency_ms.toFixed(2) : "—";

      const tdDesc = document.createElement("td");
      tdDesc.textContent = String(item.description || "");

      tr.appendChild(tdId);
      tr.appendChild(tdTool);
      tr.appendChild(tdCat);
      tr.appendChild(tdStatus);
      tr.appendChild(tdCode);
      tr.appendChild(tdLat);
      tr.appendChild(tdDesc);

      tr.className = "findings-row-clickable";
      tr.addEventListener("click", function () {
        el("inspector-pre").textContent = JSON.stringify(item, null, 2);
      });

      fragment.appendChild(tr);
    });
    tbody.appendChild(fragment);
  }

  function closeEventStream() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
  }

  function openEventStream() {
    closeEventStream();
    if (!state.bridgeUrl || !state.token || typeof EventSource === "undefined") return;
    const url = state.bridgeUrl + "/api/v1/debugger/events?token=" + encodeURIComponent(state.token);
    const es = new EventSource(url);
    es.addEventListener("debugger_frame", function (event) {
      try {
        appendFrame(JSON.parse(event.data));
      } catch (_err) {
        // Ignore malformed frame events
      }
    });
    es.addEventListener("fuzz_complete", function (event) {
      try {
        const info = JSON.parse(event.data);
        setStatus("fuzz-status", "Fuzz campaign finished (seed " + info.seed + ", " + info.total_cases + " cases).", "ok");
      } catch (_err) {
        // Ignore
      }
    });
    state.eventSource = es;
  }

  async function connectBridge() {
    try {
      const origin = validateLoopbackUrl(el("bridge-url").value);
      const resp = await fetch(origin + "/api/v1/auth/challenge");
      if (!resp.ok) {
        throw new Error("Auth challenge failed: HTTP " + resp.status);
      }
      const data = await resp.json();
      if (!data || !data.token) {
        throw new Error("Bridge returned no session token.");
      }
      state.bridgeUrl = origin;
      state.token = String(data.token);
      setStatus("bridge-status", "Connected & authenticated to " + origin, "ok");
      openEventStream();
      updateButtons();
    } catch (err) {
      state.bridgeUrl = "";
      state.token = "";
      setStatus("bridge-status", "Connection failed: " + err.message, "err");
      updateButtons();
    }
  }

  function disconnectBridge() {
    closeEventStream();
    state.bridgeUrl = "";
    state.token = "";
    state.sessionId = null;
    setStatus("bridge-status", "Disconnected.", "");
    setStatus("session-status", "No active debug session.", "");
    updateButtons();
  }

  function toggleTransportFields() {
    const mode = el("transport-type").value;
    if (mode === "stdio") {
      el("http-target-fields").classList.add("hidden");
      el("stdio-target-fields").classList.remove("hidden");
    } else {
      el("http-target-fields").classList.remove("hidden");
      el("stdio-target-fields").classList.add("hidden");
    }
  }

  async function startSession() {
    const transport = el("transport-type").value;
    const body = {
      transport: transport,
      auto_discover: Boolean(el("auto-discover").checked),
    };
    if (transport === "stdio") {
      const cmd = el("stdio-command").value.trim();
      if (!cmd) {
        setStatus("session-status", "Executable command is required for stdio.", "err");
        return;
      }
      let args = [];
      try {
        args = JSON.parse(el("stdio-args").value || "[]");
        if (!Array.isArray(args)) throw new Error("Arguments must be a JSON array.");
      } catch (err) {
        setStatus("session-status", "Invalid stdio args JSON: " + err.message, "err");
        return;
      }
      body.command = cmd;
      body.args = args.map(String);
    } else {
      const targetUrl = el("target-url").value.trim();
      if (!targetUrl) {
        setStatus("session-status", "Target MCP Server URL is required.", "err");
        return;
      }
      body.url = targetUrl;
    }

    try {
      setStatus("session-status", "Starting " + transport + " debug session...", "warn");
      const data = await apiFetch("/api/v1/debugger/session/start", {
        method: "POST",
        body: JSON.stringify(body),
      });
      state.sessionId = data.session_id;
      state.discoveredTools = Array.isArray(data.tools) ? data.tools : [];
      state.frames = [];
      if (Array.isArray(data.frames)) {
        data.frames.forEach(appendFrame);
      }
      setStatus(
        "session-status",
        "Active session " + state.sessionId + " (" + state.discoveredTools.length + " tools discovered).",
        "ok"
      );
      updateButtons();
    } catch (err) {
      setStatus("session-status", "Failed to start session: " + err.message, "err");
    }
  }

  async function stopSession() {
    if (!state.sessionId) return;
    try {
      await apiFetch("/api/v1/debugger/session/stop", {
        method: "POST",
        body: JSON.stringify({ session_id: state.sessionId }),
      });
      setStatus("session-status", "Stopped session " + state.sessionId + ".", "");
    } catch (err) {
      setStatus("session-status", "Stop error: " + err.message, "err");
    } finally {
      state.sessionId = null;
      updateButtons();
    }
  }

  async function sendRpc() {
    let payload;
    try {
      payload = JSON.parse(el("rpc-payload").value);
    } catch (err) {
      setStatus("session-status", "Invalid JSON-RPC payload: " + err.message, "err");
      return;
    }
    try {
      const data = await apiFetch("/api/v1/debugger/session/send", {
        method: "POST",
        body: JSON.stringify({ session_id: state.sessionId, message: payload }),
      });
      if (Array.isArray(data.frames)) {
        data.frames.forEach(appendFrame);
      }
      setStatus("session-status", "Request sent on session " + state.sessionId + ".", "ok");
    } catch (err) {
      setStatus("session-status", "Send failed: " + err.message, "err");
    }
  }

  async function refreshTrace() {
    if (!state.sessionId) return;
    try {
      const data = await apiFetch("/api/v1/debugger/session/trace?session_id=" + encodeURIComponent(state.sessionId));
      state.frames = Array.isArray(data.frames) ? data.frames : [];
      if (Array.isArray(data.tools)) state.discoveredTools = data.tools;
      renderTimeline();
      updateButtons();
    } catch (err) {
      setStatus("session-status", "Trace refresh failed: " + err.message, "err");
    }
  }

  async function exportTrace() {
    if (state.sessionId && state.bridgeUrl && state.token) {
      try {
        const data = await apiFetch("/api/v1/debugger/session/export?session_id=" + encodeURIComponent(state.sessionId));
        downloadJson("mcp-debug-trace.json", data);
        return;
      } catch (_err) {
        // Fall back to local frames
      }
    }
    downloadJson("mcp-debug-trace.json", {
      schema: "mcp-vulnerabilities/protocol-trace/v1",
      session_id: state.sessionId,
      frames: state.frames,
    });
  }

  async function runFuzzCampaign() {
    const selectedCats = [];
    document.querySelectorAll("#fuzz-categories input[type='checkbox']:checked").forEach(function (box) {
      selectedCats.push(box.value);
    });

    const body = {
      seed: parseSafeInt(el("fuzz-seed").value, 42),
      max_cases: parseSafeInt(el("fuzz-max-cases").value, 25, 1, 500),
      timeout_per_case: parseSafeFloat(el("fuzz-timeout").value, 2.0, 0.05, 30),
      max_string_length: parseSafeInt(el("fuzz-max-str").value, 4096, 16, 65536),
      categories: selectedCats,
      dry_run: Boolean(el("fuzz-dry-run").checked),
    };
    if (state.sessionId) {
      body.session_id = state.sessionId;
    }

    const overrideText = el("fuzz-tools-override").value.trim();
    if (overrideText) {
      try {
        const parsed = JSON.parse(overrideText);
        if (!Array.isArray(parsed)) throw new Error("Tool schemas override must be a JSON array.");
        body.tools = parsed;
      } catch (err) {
        setStatus("fuzz-status", "Invalid tool schemas JSON: " + err.message, "err");
        return;
      }
    } else if (!state.sessionId && state.discoveredTools.length) {
      body.tools = state.discoveredTools;
    }

    try {
      setStatus("fuzz-status", "Running deterministic fuzz campaign (seed " + body.seed + ")...", "warn");
      const timeoutMs = computeFuzzTimeoutMs(body.max_cases, body.timeout_per_case);
      const data = await apiFetch("/api/v1/debugger/fuzz", {
        method: "POST",
        body: JSON.stringify(body),
        timeoutMs: timeoutMs,
      });
      state.lastFuzzReport = data;
      renderFuzzReport(data);
      setStatus(
        "fuzz-status",
        (data.dry_run ? "Dry-run generated " : "Executed ") + data.total_cases + " deterministic cases (seed " + data.seed + ").",
        "ok"
      );
      updateButtons();
    } catch (err) {
      setStatus("fuzz-status", "Fuzz campaign failed: " + err.message, "err");
    }
  }

  async function exportFuzzReport() {
    if (!state.lastFuzzReport) return;
    if (!state.lastFuzzReport.dry_run && state.bridgeUrl && state.token) {
      try {
        const data = await apiFetch("/api/v1/debugger/fuzz/export");
        downloadJson("mcp-fuzz-report.json", data);
        return;
      } catch (_err) {
        // Fall back to cached report
      }
    }
    downloadJson("mcp-fuzz-report.json", state.lastFuzzReport);
  }

  function applyPreset(method) {
    const id = state.nextRpcId++;
    let msg = { jsonrpc: "2.0", id: id, method: method, params: {} };
    if (method === "initialize") {
      msg.params = {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "mcp-vuln-debugger", version: "1.0.0" },
      };
    } else if (method === "tools/call") {
      const firstTool = state.discoveredTools[0];
      msg.params = {
        name: firstTool ? String(firstTool.name || "example_tool") : "example_tool",
        arguments: {},
      };
    }
    el("rpc-payload").value = JSON.stringify(msg, null, 2);
  }

  function bindEvents() {
    el("btn-connect-bridge").addEventListener("click", connectBridge);
    el("btn-disconnect-bridge").addEventListener("click", disconnectBridge);
    el("transport-type").addEventListener("change", toggleTransportFields);
    el("btn-start-session").addEventListener("click", startSession);
    el("btn-stop-session").addEventListener("click", stopSession);
    el("btn-send-rpc").addEventListener("click", sendRpc);
    el("btn-refresh-trace").addEventListener("click", refreshTrace);
    el("btn-export-trace").addEventListener("click", exportTrace);
    el("btn-clear-trace").addEventListener("click", function () {
      state.frames = [];
      state.selectedSeq = null;
      el("inspector-pre").textContent = "Select a frame from the timeline to inspect its JSON-RPC payload.";
      renderTimeline();
      updateButtons();
    });
    el("btn-run-fuzz").addEventListener("click", runFuzzCampaign);
    el("btn-export-fuzz").addEventListener("click", exportFuzzReport);
    document.querySelectorAll("[data-preset]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        applyPreset(btn.getAttribute("data-preset"));
      });
    });
    toggleTransportFields();
    updateButtons();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindEvents);
  } else {
    bindEvents();
  }
})();
