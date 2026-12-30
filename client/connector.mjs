import tls from "node:tls";
import net from "node:net";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const ENV_FILE =
  process.env.RELAY_ENV_FILE ||
  path.join(os.homedir(), ".config", "orca-relay", "relay.env");

const CONNECT_TIMEOUT_MS = 10_000;
const IDLE_INACTIVITY_TIMEOUT_MS = 45_000;
const LOCAL_CONNECT_TIMEOUT_MS = 4_000;
const MAX_HEADER_BYTES = 16 * 1024;

const BYTE_HEARTBEAT = 0x00;
const BYTE_CLAIM = 0x01;
const BYTE_READY = 0x02;
const BYTE_FAIL = 0x03;

function loadEnvFallback() {
  if (!fs.existsSync(ENV_FILE)) return;
  const lines = fs.readFileSync(ENV_FILE, "utf8").split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    const v = line.slice(eq + 1).trim();
    if (!process.env[k]) process.env[k] = v;
  }
}

loadEnvFallback();

const RELAY_HOST = (process.env.RELAY_HOST || "").trim();
const RELAY_PORT = Number(process.env.RELAY_PORT || 443);
const RELAY_HOST_PATH = process.env.RELAY_HOST_PATH || "/orca-e2ee-relay/host";
const LOCAL_ORCA_HOST = process.env.LOCAL_ORCA_HOST || "127.0.0.1";
const LOCAL_ORCA_PORT = Number(process.env.LOCAL_ORCA_PORT || 6768);
const POOL_SIZE = Number(process.env.POOL_SIZE || 3);
const HOST_SECRET = process.env.HOST_SECRET || "";
const CHANNEL_ID = (process.env.CHANNEL_ID || "").trim();

if (!RELAY_HOST) {
  console.error(
    `[${new Date().toISOString()}] fatal: missing RELAY_HOST (set RELAY_HOST in environment or ${ENV_FILE})`
  );
  process.exit(1);
}
if (HOST_SECRET.length < 32) {
  console.error(
    `[${new Date().toISOString()}] fatal: missing or short HOST_SECRET`
  );
  process.exit(1);
}

function log(msg) {
  console.log(`[${new Date().toISOString()}] ${msg}`);
}

function wsAccept(secWebSocketKey) {
  return crypto
    .createHash("sha1")
    .update(secWebSocketKey + WS_GUID, "utf8")
    .digest("base64");
}

function parseHttp101Headers(headerText, expectedAccept) {
  const lines = headerText.split("\r\n");
  if (!lines[0] || !/^HTTP\/1\.1\s+101\b/i.test(lines[0])) {
    return { ok: false, reason: `status=${lines[0] || "empty"}` };
  }
  const headers = Object.create(null);
  for (let i = 1; i < lines.length; i++) {
    const idx = lines[i].indexOf(":");
    if (idx <= 0) continue;
    const k = lines[i].slice(0, idx).trim().toLowerCase();
    const v = lines[i].slice(idx + 1).trim();
    headers[k] = v;
  }
  if (headers["sec-websocket-accept"] !== expectedAccept) {
    return { ok: false, reason: "sec-websocket-accept mismatch" };
  }
  return { ok: true, headers };
}

function discoverOrcaPorts() {
  const ports = [];
  try {
    const out = execFileSync(
      "lsof",
      ["-nP", "-iTCP:6768-6780", "-sTCP:LISTEN"],
      { encoding: "utf8", timeout: 2000, stdio: ["ignore", "pipe", "ignore"] }
    );
    for (const line of out.split(/\r?\n/)) {
      if (!/^Orca\b/i.test(line)) continue;
      const m = line.match(/:(\d+)\s+\(LISTEN\)/);
      if (m) {
        const p = Number(m[1]);
        if (p >= 6768 && p <= 6780 && !ports.includes(p)) {
          ports.push(p);
        }
      }
    }
  } catch {
    // lsof failed or no match
  }
  return ports;
}

function connectLocalOrcaOnce(port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: LOCAL_ORCA_HOST, port });
    let settled = false;
    let buf = Buffer.alloc(0);
    const localKey = crypto.randomBytes(16).toString("base64");
    const expectedAccept = wsAccept(localKey);

    const cleanup = () => {
      clearTimeout(timer);
      sock.off("connect", onConnect);
      sock.off("data", onData);
      sock.off("error", onError);
      sock.off("close", onClose);
      sock.off("end", onClose);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      sock.destroy();
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const timer = setTimeout(
      () => fail(new Error(`local_timeout:${port}`)),
      timeoutMs
    );
    timer.unref();

    const onError = (err) => fail(err);
    const onClose = () => fail(new Error(`local_closed:${port}`));

    const onConnect = () => {
      sock.setTimeout(0);
      sock.setNoDelay(true);
      sock.setKeepAlive(true, 15_000);
      sock.write(
        `GET / HTTP/1.1\r\n` +
          `Host: ${LOCAL_ORCA_HOST}:${port}\r\n` +
          `Upgrade: websocket\r\n` +
          `Connection: Upgrade\r\n` +
          `Sec-WebSocket-Key: ${localKey}\r\n` +
          `Sec-WebSocket-Version: 13\r\n\r\n`
      );
    };

    const onData = (chunk) => {
      if (settled) return;
      buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
      const headerEnd = buf.indexOf("\r\n\r\n");
      if (headerEnd === -1) {
        if (buf.length > MAX_HEADER_BYTES) {
          fail(new Error("local_header_too_large"));
        }
        return;
      }
      const headerText = buf.subarray(0, headerEnd).toString("latin1");
      const parsed = parseHttp101Headers(headerText, expectedAccept);
      if (!parsed.ok) {
        fail(new Error(`local_upgrade_failed:${parsed.reason}`));
        return;
      }
      const localTrailing = buf.subarray(headerEnd + 4);
      settled = true;
      cleanup();
      resolve({ sock, port, localTrailing });
    };

    sock.on("connect", onConnect);
    sock.on("data", onData);
    sock.on("error", onError);
    sock.on("close", onClose);
    sock.on("end", onClose);
  });
}

async function connectLocalOrca() {
  const tried = new Set();
  const candidates = [LOCAL_ORCA_PORT];
  let lastErr = null;

  for (let i = 0; i < candidates.length; i++) {
    const port = candidates[i];
    if (tried.has(port)) continue;
    tried.add(port);
    try {
      return await connectLocalOrcaOnce(port, LOCAL_CONNECT_TIMEOUT_MS);
    } catch (err) {
      lastErr = err;
      if (i === 0) {
        const discovered = discoverOrcaPorts();
        for (const p of discovered) {
          if (!candidates.includes(p)) candidates.push(p);
        }
      }
    }
  }
  throw lastErr || new Error("local_orca_unreachable");
}

let nextConnId = 1;
let shuttingDown = false;
let connectingCount = 0;
let activeBridges = 0;
let consecutiveFailures = 0;
let refillTimer = null;

const idlePool = [];

function scheduleRefill(delayMs = 0) {
  if (shuttingDown) return;
  if (refillTimer) return;
  refillTimer = setTimeout(() => {
    refillTimer = null;
    ensurePool();
  }, delayMs);
  refillTimer.unref();
}

function ensurePool() {
  if (shuttingDown) return;
  const deficit = POOL_SIZE - (idlePool.length + connectingCount);
  if (deficit <= 0) return;
  for (let i = 0; i < deficit; i++) {
    openPooledConnection();
  }
}

function removeFromIdle(entry) {
  const idx = idlePool.indexOf(entry);
  if (idx !== -1) idlePool.splice(idx, 1);
  if (entry.detachIdle) {
    entry.detachIdle();
    entry.detachIdle = null;
  }
}

async function handleClaim(entry, trailingAfterClaim) {
  const { sock: cloudSock } = entry;
  entry.state = "CLAIMING";
  removeFromIdle(entry);

  // Immediately replenish pre-warmed pool
  ensurePool();

  // Pause cloudSock while establishing local Orca WS connection so no bytes are dropped
  cloudSock.pause();

  let cloudClosed = false;
  const onCloudGone = () => {
    cloudClosed = true;
  };
  cloudSock.on("close", onCloudGone);
  cloudSock.on("error", onCloudGone);
  cloudSock.on("end", onCloudGone);

  let localConn = null;
  try {
    localConn = await connectLocalOrca();
  } catch (err) {
    cloudSock.off("close", onCloudGone);
    cloudSock.off("error", onCloudGone);
    cloudSock.off("end", onCloudGone);
    log(`conn#${entry.id} local Orca connect failed: ${err.message}`);
    try {
      if (!cloudClosed && cloudSock.writable && !cloudSock.destroyed) {
        cloudSock.write(Buffer.from([BYTE_FAIL]));
      }
    } catch {
      // ignore
    }
    cloudSock.destroy();
    return;
  }

  cloudSock.off("close", onCloudGone);
  cloudSock.off("error", onCloudGone);
  cloudSock.off("end", onCloudGone);

  const { sock: localSock, port: localPort, localTrailing } = localConn;

  if (cloudClosed || cloudSock.destroyed || !cloudSock.writable) {
    localSock.destroy();
    cloudSock.destroy();
    return;
  }

  try {
    if (localTrailing && localTrailing.length > 0) {
      cloudSock.write(Buffer.concat([Buffer.from([BYTE_READY]), localTrailing]));
    } else {
      cloudSock.write(Buffer.from([BYTE_READY]));
    }
    if (trailingAfterClaim && trailingAfterClaim.length > 0) {
      localSock.write(trailingAfterClaim);
    }
  } catch {
    localSock.destroy();
    cloudSock.destroy();
    return;
  }

  entry.state = "BRIDGED";
  activeBridges++;
  log(
    `conn#${entry.id} bridged to local Orca :${localPort} (pool=${idlePool.length}, active=${activeBridges})`
  );

  let tornDown = false;
  const teardown = () => {
    if (tornDown) return;
    tornDown = true;
    activeBridges = Math.max(0, activeBridges - 1);
    if (!cloudSock.destroyed) cloudSock.destroy();
    if (!localSock.destroyed) localSock.destroy();
    log(
      `conn#${entry.id} bridge closed (pool=${idlePool.length}, active=${activeBridges})`
    );
    ensurePool();
  };

  cloudSock.on("close", teardown);
  cloudSock.on("error", teardown);
  localSock.on("close", teardown);
  localSock.on("error", teardown);

  cloudSock.resume();
  cloudSock.pipe(localSock);
  localSock.pipe(cloudSock);
}

function enterIdle(entry, extraBytes) {
  const { sock: cloudSock } = entry;
  entry.state = "IDLE";

  let inactivityTimer = null;
  const resetInactivityTimer = () => {
    if (inactivityTimer) clearTimeout(inactivityTimer);
    inactivityTimer = setTimeout(() => {
      if (entry.state !== "IDLE") return;
      log(
        `conn#${entry.id} idle inactivity timeout (${IDLE_INACTIVITY_TIMEOUT_MS}ms), reconnecting`
      );
      entry.state = "CLOSED";
      removeFromIdle(entry);
      cloudSock.destroy();
      scheduleRefill(200);
    }, IDLE_INACTIVITY_TIMEOUT_MS);
    inactivityTimer.unref();
  };

  const onIdleData = (chunk) => {
    if (entry.state !== "IDLE") return;
    for (let i = 0; i < chunk.length; i++) {
      const b = chunk[i];
      if (b === BYTE_HEARTBEAT) {
        resetInactivityTimer();
        try {
          if (cloudSock.writable && !cloudSock.destroyed) {
            cloudSock.write(Buffer.from([BYTE_HEARTBEAT]));
          }
        } catch {
          onIdleGone("pong_write_error");
          return;
        }
      } else if (b === BYTE_CLAIM) {
        const trailing = chunk.subarray(i + 1);
        void handleClaim(entry, trailing);
        return;
      } else {
        onIdleGone(`unexpected_byte_0x${b.toString(16)}`);
        return;
      }
    }
  };

  const onIdleGone = (reason = "closed") => {
    if (entry.state !== "IDLE") return;
    entry.state = "CLOSED";
    removeFromIdle(entry);
    cloudSock.destroy();
    log(`conn#${entry.id} idle dropped (${reason}, pool=${idlePool.length})`);
    scheduleRefill(500);
  };

  const onClose = () => onIdleGone("close");
  const onEnd = () => onIdleGone("end");
  const onError = (err) => onIdleGone(`error:${err.code || err.message}`);

  entry.detachIdle = () => {
    if (inactivityTimer) {
      clearTimeout(inactivityTimer);
      inactivityTimer = null;
    }
    cloudSock.off("data", onIdleData);
    cloudSock.off("close", onClose);
    cloudSock.off("end", onEnd);
    cloudSock.off("error", onError);
  };

  idlePool.push(entry);
  resetInactivityTimer();
  cloudSock.on("data", onIdleData);
  cloudSock.on("close", onClose);
  cloudSock.on("end", onEnd);
  cloudSock.on("error", onError);

  log(
    `conn#${entry.id} ready in idle pool (pool=${idlePool.length}, active=${activeBridges})`
  );

  if (extraBytes && extraBytes.length > 0) {
    onIdleData(extraBytes);
  }
}

function openPooledConnection() {
  if (shuttingDown) return;
  connectingCount++;
  const id = nextConnId++;
  const wsKey = crypto.randomBytes(16).toString("base64");
  const expectedAccept = wsAccept(wsKey);

  let settled = false;
  let headerBuf = Buffer.alloc(0);

  const tlsOpts = {
    host: RELAY_HOST,
    port: RELAY_PORT,
    ALPNProtocols: ["http/1.1"],
    rejectUnauthorized: true,
  };
  if (!net.isIP(RELAY_HOST)) {
    tlsOpts.servername = RELAY_HOST;
  }
  const cloudSock = tls.connect(tlsOpts);

  const failConnect = (reason) => {
    if (settled) return;
    settled = true;
    clearTimeout(connectTimer);
    connectingCount = Math.max(0, connectingCount - 1);
    cloudSock.off("secureConnect", onSecureConnect);
    cloudSock.off("data", onHandshakeData);
    cloudSock.off("error", onConnectError);
    cloudSock.off("close", onConnectClose);
    cloudSock.off("end", onConnectClose);
    cloudSock.destroy();
    consecutiveFailures++;
    const backoffMs = Math.min(
      15_000,
      1000 * Math.pow(2, Math.min(consecutiveFailures - 1, 4))
    );
    log(`conn#${id} connect failed (${reason}); retry in ${backoffMs}ms`);
    scheduleRefill(backoffMs);
  };

  const connectTimer = setTimeout(
    () => failConnect("connect_timeout"),
    CONNECT_TIMEOUT_MS
  );
  connectTimer.unref();

  const onConnectError = (err) =>
    failConnect(err.code || err.message || "tls_error");
  const onConnectClose = () => failConnect("closed_during_handshake");

  const onSecureConnect = () => {
    cloudSock.setTimeout(0);
    cloudSock.setNoDelay(true);
    cloudSock.setKeepAlive(true, 15_000);
    const channelHeader = CHANNEL_ID
      ? `X-Relay-Channel: ${CHANNEL_ID}\r\n`
      : "";
    cloudSock.write(
      `GET ${RELAY_HOST_PATH} HTTP/1.1\r\n` +
        `Host: ${RELAY_HOST}\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${wsKey}\r\n` +
        `Sec-WebSocket-Version: 13\r\n` +
        channelHeader +
        `X-Relay-Auth: ${HOST_SECRET}\r\n\r\n`
    );
  };

  const onHandshakeData = (chunk) => {
    if (settled) return;
    headerBuf = headerBuf.length === 0 ? chunk : Buffer.concat([headerBuf, chunk]);
    const headerEnd = headerBuf.indexOf("\r\n\r\n");
    if (headerEnd === -1) {
      if (headerBuf.length > MAX_HEADER_BYTES) {
        failConnect("header_too_large");
      }
      return;
    }

    const headerText = headerBuf.subarray(0, headerEnd).toString("latin1");
    const parsed = parseHttp101Headers(headerText, expectedAccept);
    if (!parsed.ok) {
      failConnect(`upgrade_rejected:${parsed.reason}`);
      return;
    }

    const extra = headerBuf.subarray(headerEnd + 4);
    settled = true;
    clearTimeout(connectTimer);
    connectingCount = Math.max(0, connectingCount - 1);
    consecutiveFailures = 0;

    cloudSock.off("secureConnect", onSecureConnect);
    cloudSock.off("data", onHandshakeData);
    cloudSock.off("error", onConnectError);
    cloudSock.off("close", onConnectClose);
    cloudSock.off("end", onConnectClose);

    const entry = {
      id,
      sock: cloudSock,
      state: "IDLE",
      detachIdle: null,
    };
    enterIdle(entry, extra);
    ensurePool();
  };

  cloudSock.on("secureConnect", onSecureConnect);
  cloudSock.on("data", onHandshakeData);
  cloudSock.on("error", onConnectError);
  cloudSock.on("close", onConnectClose);
  cloudSock.on("end", onConnectClose);
}

function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  log(`received ${signal}, shutting down`);
  if (refillTimer) {
    clearTimeout(refillTimer);
    refillTimer = null;
  }
  for (const entry of idlePool.splice(0)) {
    if (entry.detachIdle) entry.detachIdle();
    entry.sock.destroy();
  }
  process.exit(0);
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

// Periodic pool health safeguard
const poolGuard = setInterval(() => ensurePool(), 10_000);
poolGuard.unref();

log(
  `orca-e2ee-connector starting (target=${RELAY_HOST}:${RELAY_PORT}, pool=${POOL_SIZE}, local=${LOCAL_ORCA_HOST}:${LOCAL_ORCA_PORT})`
);
ensurePool();
