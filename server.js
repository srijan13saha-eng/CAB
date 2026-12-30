const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { WebSocketServer, WebSocket } = require("ws");
const pool = require("./dbse");

const PORT = Number(process.env.PORT || 3001);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const TRUST_PROXY = process.env.TRUST_PROXY === "1";
const UNLOCK_CODE = process.env.UNLOCK_CODE || "LOVE";
const HISTORY_LIMIT = Number(process.env.HISTORY_LIMIT || 100);
const REACTION_LIMIT = Number(process.env.REACTION_LIMIT || 300);
const MAX_WS_BYTES = Number(process.env.MAX_WS_BYTES || 1_500_000);
const HEARTBEAT_INTERVAL_MS = Number(process.env.HEARTBEAT_INTERVAL_MS || 30_000);

if (!process.env.UNLOCK_CODE) {
  console.warn("Warning: UNLOCK_CODE not set; defaulting to 'LOVE'.");
}

const STATIC_FILES = {
  "/": { file: "index.html", type: "text/html; charset=utf-8" },
  "/index.html": { file: "index.html", type: "text/html; charset=utf-8" },
  "/manifest.json": { file: "manifest.json", type: "application/manifest+json; charset=utf-8" },
  "/sw.js": { file: "sw.js", type: "application/javascript; charset=utf-8" },
};

const authAttempts = new Map();
function allowAuth(ip) {
  const now = Date.now();
  const windowMs = 60_000;
  const maxAttempts = 15;
  const list = (authAttempts.get(ip) || []).filter((t) => now - t < windowMs);
  if (list.length >= maxAttempts) return false;
  list.push(now);
  authAttempts.set(ip, list);
  return true;
}

function getClientIp(req) {
  if (TRUST_PROXY) {
    const fwd = req.headers["x-forwarded-for"];
    if (typeof fwd === "string" && fwd.trim()) return fwd.split(",")[0].trim();
  }
  return req.socket.remoteAddress || "local";
}

function timingSafeMatch(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);

  if (req.method === "GET" && STATIC_FILES[url.pathname]) {
    const { file, type } = STATIC_FILES[url.pathname];
    fs.readFile(path.join(__dirname, file), (err, content) => {
      if (err) {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Not found");
        return;
      }
      res.writeHead(200, { "Content-Type": type });
      res.end(content);
    });
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/auth") {
    const ip = getClientIp(req);
    if (!allowAuth(ip)) {
      res.writeHead(429, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "rate_limited" }));
      return;
    }

    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 4096) req.destroy();
    });
    req.on("end", () => {
      try {
        const { code = "" } = JSON.parse(body || "{}");
        const ok = typeof code === "string" && timingSafeMatch(code, UNLOCK_CODE);
        res.writeHead(ok ? 200 : 401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok }));
      } catch {
        if (!res.destroyed) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false }));
        }
      }
    });
    return;
  }

  res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
  res.end("Not found");
});

const wss = new WebSocketServer({ server, maxPayload: MAX_WS_BYTES });

function broadcastToRoom(roomId, dataObj, excludeWs = null) {
  const raw = JSON.stringify(dataObj);
  for (const client of wss.clients) {
    if (client.readyState === WebSocket.OPEN && client !== excludeWs && client.roomId === roomId) {
      client.send(raw, (err) => {
        if (err) console.warn("WebSocket broadcast failed:", err.message);
      });
    }
  }
}

// Avoid announcing a client offline if another tab/connection with the same
// clientId is still connected to the same room.
function hasAnotherConnection(roomId, clientId, excludedWs) {
  for (const client of wss.clients) {
    if (
      client !== excludedWs &&
      client.readyState === WebSocket.OPEN &&
      client.roomId === roomId &&
      client.clientId === clientId
    ) return true;
  }
  return false;
}

wss.on("connection", (ws) => {
  ws.roomId = null;
  ws.clientId = null;
  ws.isAlive = true;

  ws.on("pong", () => {
    ws.isAlive = true;
  });

  ws.on("message", async(raw) => {
    const text = raw.toString();
    if (Buffer.byteLength(text, "utf8") > MAX_WS_BYTES) return;

    let msg;
    try {
      msg = JSON.parse(text);
    } catch {
      return;
    }

    if (msg.type === "join" && typeof msg.roomId === "string" && typeof msg.clientId === "string") {
  const nextRoomId = msg.roomId.trim().slice(0, 64);
  const nextClientId = msg.clientId.trim().slice(0, 64);
  if (!nextRoomId || !nextClientId) return;

  const previousRoomId = ws.roomId;
  const previousClientId = ws.clientId;

  ws.roomId = nextRoomId;
  ws.clientId = nextClientId;

  if (
    previousRoomId && previousClientId &&
    (previousRoomId !== nextRoomId || previousClientId !== nextClientId) &&
    !hasAnotherConnection(previousRoomId, previousClientId, ws)
  ) {
    broadcastToRoom(previousRoomId, {
      type: "presence",
      state: "offline",
      clientId: previousClientId,
      ts: Date.now(),
    }, ws);
  }

 try {
  // Retrieve messages and reactions simultaneously.
  const [messageResult, reactionResult] = await Promise.all([
    pool.query(
      `SELECT id, ts, client_id, envelope
       FROM messages
       WHERE room_id = $1
       ORDER BY ts DESC, id DESC
       LIMIT $2`,
      [nextRoomId, HISTORY_LIMIT]
    ),

    pool.query(
      `SELECT id, target_id, ts, client_id, envelope
       FROM reactions
       WHERE room_id = $1
       ORDER BY ts DESC, id DESC
       LIMIT $2`,
      [nextRoomId, REACTION_LIMIT]
    )
  ]);

  // Convert database rows into the format expected by the frontend.
  const envelopes = messageResult.rows.reverse().map(row => ({
    id: row.id,
    ts: Number(row.ts),
    clientId: row.client_id,
    envelope: row.envelope,
  }));

  const reactions = reactionResult.rows.reverse().map(row => ({
    id: row.id,
    targetId: row.target_id,
    ts: Number(row.ts),
    clientId: row.client_id,
    envelope: row.envelope,
  }));

  // Ensure this socket hasn't changed rooms during the queries.
  if (
    ws.readyState !== WebSocket.OPEN ||
    ws.roomId !== nextRoomId ||
    ws.clientId !== nextClientId
  ) return;

  ws.send(JSON.stringify({
    type: "history",
    envelopes,
    reactions,
  }));

  broadcastToRoom(
    nextRoomId,
    {
      type: "presence",
      state: "online",
      clientId: nextClientId,
      ts: Date.now(),
    },
    ws
  );

} catch (err) {
  console.error("Failed to retrieve chat history:", err.message);
}

  return;
}

    if (!ws.roomId || !ws.clientId) return;

    if (msg.type === "presence" && (msg.state === "online" || msg.state === "offline")) {
      // Do not allow one tab to mark a user offline while another tab is active.
      if (msg.state === "offline" && hasAnotherConnection(ws.roomId, ws.clientId, ws)) return;
      broadcastToRoom(
        ws.roomId,
        { type: "presence", state: msg.state, clientId: ws.clientId, ts: Date.now() },
        ws
      );
      return;
    }

    if (msg.type === "typing") {
      broadcastToRoom(
        ws.roomId,
        { type: "typing", typing: Boolean(msg.typing), clientId: ws.clientId, ts: Date.now() },
        ws
      );
      return;
    }

    if (msg.type === "cipher" && msg.envelope && typeof msg.envelope === "object") {
  const entry = {
    id: crypto.randomUUID(),
    ts: Date.now(),
    clientId: ws.clientId,
    envelope: msg.envelope,
  };

  try {
    await pool.query(
      `INSERT INTO messages (id, room_id, client_id, ts, envelope)
       VALUES ($1, $2, $3, $4, $5)`,
      [
        entry.id,
        ws.roomId,
        entry.clientId,
        entry.ts,
        entry.envelope,
      ]
    );

    // Only acknowledge and broadcast after successful database storage.
    if (ws.readyState !== WebSocket.OPEN) return;

    ws.send(JSON.stringify({
      type: "ack",
      tempId: msg.tempId || null,
      id: entry.id,
      ts: entry.ts,
    }));

    broadcastToRoom(ws.roomId, { type: "cipher", ...entry }, ws);

  } catch (err) {
    console.error("Failed to save message:", err.message);
  }

  return;
}

    if (
      msg.type === "reaction" &&
      typeof msg.targetId === "string" &&
      msg.envelope && typeof msg.envelope === "object"
    ) {
      const reactionEntry = {
        id: crypto.randomUUID(),
        targetId: msg.targetId.slice(0, 64),
        ts: Date.now(),
        clientId: ws.clientId,
        envelope: msg.envelope,
      };
      try {
    await pool.query(
      `INSERT INTO reactions
       (id, room_id, target_id, client_id, ts, envelope)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        reactionEntry.id,
        ws.roomId,
        reactionEntry.targetId,
        reactionEntry.clientId,
        reactionEntry.ts,
        reactionEntry.envelope,
      ]
    );

    if (ws.readyState !== WebSocket.OPEN) return;

    broadcastToRoom(
      ws.roomId,
      { type: "reaction", ...reactionEntry },
      ws
    );

  } catch (err) {
    console.error("Failed to save reaction:", err.message);
  }

  return;
    }
  });

  ws.on("close", () => {
    if (ws.roomId && ws.clientId && !hasAnotherConnection(ws.roomId, ws.clientId, ws)) {
      broadcastToRoom(
        ws.roomId,
        { type: "presence", state: "offline", clientId: ws.clientId, ts: Date.now() },
        ws
      );
    }
  });

  ws.on("error", (err) => {
    console.warn("WebSocket connection error:", err.message);
  });
});

// Server-side heartbeat: terminate sockets that did not answer the previous ping.
const heartbeatTimer = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.readyState !== WebSocket.OPEN) continue;
    if (ws.isAlive === false) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
}, HEARTBEAT_INTERVAL_MS);

wss.on("close", () => clearInterval(heartbeatTimer));
server.on("close", () => clearInterval(heartbeatTimer));
pool.query("SELECT 1")
  .then(() => console.log("PostgreSQL connection successful"))
  .catch((err) => console.error("PostgreSQL connection failed:", err.message));

server.listen(PORT, BIND_HOST, () => {
  console.log(`Relay listening on http://${BIND_HOST}:${PORT}`);
  console.log(`WebSocket heartbeat interval: ${HEARTBEAT_INTERVAL_MS}ms`);
});
