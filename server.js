const crypto = require("crypto");
const path = require("path");
const express = require("express");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const APP_PASSWORD = process.env.APP_PASSWORD || "";
const ANTHROPIC_VERSION = "2026-10-21";

const UUID_EXTRACT_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
const UUID_EXACT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

app.disable("x-powered-by");
app.use(express.json({ limit: "256kb" }));

// Basic security headers
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  next();
});

app.use(express.static(path.join(__dirname, "public"), { index: "index.html" }));

// --- Helpers ---
function sha256(str) {
  return crypto.createHash("sha256").update(String(str)).digest();
}

function checkPassword(req, res, next) {
  if (!APP_PASSWORD) return next();
  const provided = String(req.headers["x-app-password"] || "");
  if (!provided) {
    return res.status(401).json({ error: "Access password required." });
  }
  const ok = crypto.timingSafeEqual(sha256(provided), sha256(APP_PASSWORD));
  if (!ok) {
    return res.status(401).json({ error: "Incorrect access password." });
  }
  return next();
}

function cleanHeaderValue(raw) {
  return String(raw || "").replace(/[\r\n]/g, "").trim();
}

function normalizeSessionKey(raw) {
  return cleanHeaderValue(raw)
    .replace(/^sessionKey\s*=\s*/i, "")
    .replace(/;.*$/, "")
    .trim();
}

function extractUuid(raw) {
  const m = String(raw || "").trim().match(UUID_EXTRACT_RE);
  return m ? m[0].toLowerCase() : "";
}

function isChallengeResponse(upstreamRes, contentType, bodyText) {
  const mitigated = upstreamRes.headers.get("cf-mitigated");
  if (mitigated) return true;
  if (contentType.includes("text/html") && (upstreamRes.status === 403 || upstreamRes.status === 503)) {
    return /just a moment|cloudflare|attention required|cf-chl|challenge/i.test(bodyText);
  }
  return false;
}

function initSse(res) {
  res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  if (typeof res.flushHeaders === "function") res.flushHeaders();
}

function sendSse(res, event, data) {
  if (res.writableEnded) return;
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function redactSecrets(text, secrets) {
  let out = String(text || "");
  for (const s of secrets) {
    if (s && s.length >= 6) {
      out = out.split(s).join("[REDACTED]");
    }
  }
  return out;
}

// --- Routes ---
app.get("/healthz", (req, res) => {
  res.status(200).json({ ok: true });
});

app.get("/api/config", (req, res) => {
  res.json({ authRequired: Boolean(APP_PASSWORD) });
});

// Mode 1: Relay prompt to claude.ai web chat using sessionKey + chat URL
app.post("/api/send", checkPassword, async (req, res) => {
  const sessionKey = normalizeSessionKey(req.body?.sessionKey);
  const chatId = extractUuid(req.body?.chatUrl);
  const rawOrgId = String(req.body?.orgId || "").trim();
  const prompt = String(req.body?.prompt || "");
  const timezone = cleanHeaderValue(req.body?.timezone || "UTC") || "UTC";

  if (!sessionKey) {
    return res.status(400).json({ error: "Claude sessionKey is required." });
  }
  if (!chatId || !UUID_EXACT_RE.test(chatId)) {
    return res.status(400).json({ error: "Valid Claude chat URL or conversation UUID is required." });
  }
  if (rawOrgId && !UUID_EXACT_RE.test(rawOrgId)) {
    return res.status(400).json({ error: "Organization ID must be a valid UUID (or leave blank to auto-detect)." });
  }
  if (!prompt.trim()) {
    return res.status(400).json({ error: "Prompt cannot be empty." });
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(new Error("Upstream request timed out")), 180_000);
  res.on("close", () => {
    clearTimeout(timeout);
    if (!res.writableEnded) controller.abort();
  });

  const baseHeaders = {
    Cookie: `sessionKey=${sessionKey}`,
    "Content-Type": "application/json",
    Origin: "https://claude.ai",
    Referer: `https://claude.ai/chat/${chatId}`,
    "User-Agent":
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  };

  try {
    let orgId = rawOrgId.toLowerCase();

    // Auto-detect Organization ID if not supplied
    if (!orgId) {
      const orgRes = await fetch("https://claude.ai/api/organizations", {
        method: "GET",
        headers: { ...baseHeaders, Accept: "application/json" },
        signal: controller.signal,
      });
      const orgType = orgRes.headers.get("content-type") || "";
      const orgText = await orgRes.text();

      if (!orgRes.ok) {
        if (isChallengeResponse(orgRes, orgType, orgText)) {
          return res.status(502).json({
            error:
              "claude.ai blocked this server IP with Cloudflare bot protection while fetching your Organization ID. Try pasting your Organization ID (lastActiveOrg cookie) manually, or switch to the Direct API tab.",
          });
        }
        return res.status(orgRes.status >= 400 && orgRes.status < 600 ? orgRes.status : 502).json({
          error: `Could not fetch organizations (HTTP ${orgRes.status}): ${redactSecrets(orgText.slice(0, 300), [sessionKey])}`,
        });
      }

      let orgs;
      try {
        orgs = JSON.parse(orgText);
      } catch {
        return res.status(502).json({
          error: "claude.ai returned an unexpected non-JSON response for /api/organizations.",
        });
      }

      const firstUuid = Array.isArray(orgs) ? orgs[0]?.uuid : "";
      if (!firstUuid || !UUID_EXACT_RE.test(firstUuid)) {
        return res.status(502).json({
          error: "No organization UUID found. Check that your sessionKey is valid and still signed in.",
        });
      }
      orgId = firstUuid.toLowerCase();
    }

    // Send prompt to the conversation completion endpoint
    const completionUrl = `https://claude.ai/api/organizations/${orgId}/chat_conversations/${chatId}/completion`;
    const upstream = await fetch(completionUrl, {
      method: "POST",
      headers: { ...baseHeaders, Accept: "text/event-stream" },
      body: JSON.stringify({
        prompt,
        timezone,
        attachments: [],
        files: [],
      }),
      signal: controller.signal,
    });

    const contentType = upstream.headers.get("content-type") || "";
    if (!upstream.ok) {
      const errText = await upstream.text();
      if (isChallengeResponse(upstream, contentType, errText)) {
        return res.status(502).json({
          error:
            "claude.ai blocked this server IP with Cloudflare bot protection (HTTP " +
            upstream.status +
            "). This happens frequently on cloud hosts like Render. Switch to the Direct API tab for reliable server-based sending.",
        });
      }
      return res.status(upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502).json({
        error: `claude.ai returned HTTP ${upstream.status}: ${redactSecrets(errText.slice(0, 400), [sessionKey])}`,
      });
    }

    initSse(res);
    sendSse(res, "meta", { orgId, chatId });

    if (!upstream.body) {
      sendSse(res, "done", {});
      return res.end();
    }

    // Stream & normalize SSE events from claude.ai
    const reader = upstream.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() ?? "";

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line.startsWith("data:")) continue;
        const payload = line.slice(5).trim();
        if (!payload || payload === "[DONE]") continue;
        let event;
        try {
          event = JSON.parse(payload);
        } catch {
          continue;
        }
        if (event.type === "error" || event.error) {
          const msg = event.error?.message || event.error || "Stream error from claude.ai";
          sendSse(res, "error", { message: redactSecrets(msg, [sessionKey]) });
          continue;
        }
        const chunk =
          typeof event.completion === "string"
            ? event.completion
            : typeof event.delta?.text === "string"
              ? event.delta.text
              : "";
        if (chunk) {
          sendSse(res, "chunk", { text: chunk });
        }
      }
    }

    sendSse(res, "done", {});
    return res.end();
  } catch (err) {
    if (controller.signal.aborted && res.writableEnded) return;
    const message = redactSecrets(err?.message || "Unexpected server error", [sessionKey]);
    if (res.headersSent) {
      sendSse(res, "error", { message });
      return res.end();
    }
    return res.status(502).json({ error: message });
  } finally {
    clearTimeout(timeout);
  }
});

// Mode 2: Official Anthropic Messages API proxy (reliable on Render / cloud IPs)
app.post("/api/messages", checkPassword, async (req, res) => {
  const apiKey = cleanHeaderValue(req.body?.apiKey);
  const model = cleanHeaderValue(req.body?.model || "claude-sonnet-5-6");
  const maxTokens = Math.min(128000, Math.max(1, parseInt(req.body?.maxTokens, 10) || 2048));
  const system = typeof req.body?.system === "string" ? req.body.system.trim() : "";
  const rawMessages = Array.isArray(req.body?.messages) ? req.body.messages : [];

  if (!apiKey) {
    return res.status(400).json({ error: "Anthropic API key is required." });
  }
  if (!model) {
    return res.status(400).json({ error: "Model ID is required." });
  }

  const messages = rawMessages
    .filter((m) => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string" && m.content.trim())
    .map((m) => ({ role: m.role, content: m.content }));

  if (messages.length === 0) {
    return res.status(400).json({ error: "At least one message is required." });
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(new Error("Upstream request timed out")), 180_000);
  res.on("close", () => {
    clearTimeout(timeout);
    if (!res.writableEnded) controller.abort();
  });

  const payload = {
    model,
    max_tokens: maxTokens,
    stream: true,
    messages,
  };
  if (system) payload.system = system;

  try {
    const upstream = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "anthropic-version": ANTHROPIC_VERSION,
        "content-type": "application/json",
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    if (!upstream.ok) {
      const errText = await upstream.text();
      let detail = errText;
      try {
        detail = JSON.parse(errText)?.error?.message || errText;
      } catch {
        // leave raw
      }
      return res.status(upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502).json({
        error: `Anthropic API HTTP ${upstream.status}: ${redactSecrets(detail.slice(0, 400), [apiKey])}`,
      });
    }

    initSse(res);
    const reader = upstream.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let inputTokens = null;
    let outputTokens = null;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() ?? "";

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line.startsWith("data:")) continue;
        const dataStr = line.slice(5).trim();
        if (!dataStr || dataStr === "[DONE]") continue;
        let event;
        try {
          event = JSON.parse(dataStr);
        } catch {
          continue;
        }
        if (event.type === "message_start" && event.message?.usage) {
          inputTokens = event.message.usage.input_tokens;
        } else if (event.type === "content_block_delta" && event.delta?.type === "text_delta") {
          sendSse(res, "chunk", { text: event.delta.text });
        } else if (event.type === "message_delta" && event.usage) {
          outputTokens = event.usage.output_tokens;
        } else if (event.type === "error") {
          sendSse(res, "error", { message: event.error?.message || "Stream error" });
        }
      }
    }

    sendSse(res, "meta", { model, inputTokens, outputTokens });
    sendSse(res, "done", {});
    return res.end();
  } catch (err) {
    if (controller.signal.aborted && res.writableEnded) return;
    const message = redactSecrets(err?.message || "Unexpected server error", [apiKey]);
    if (res.headersSent) {
      sendSse(res, "error", { message });
      return res.end();
    }
    return res.status(502).json({ error: message });
  } finally {
    clearTimeout(timeout);
  }
});

// Fallback to index.html for SPA convenience
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Claude Prompt Sender listening on http://0.0.0.0:${PORT}`);
  if (!APP_PASSWORD) {
    console.log("Tip: Set APP_PASSWORD env var on Render to restrict access to your instance.");
  }
});
