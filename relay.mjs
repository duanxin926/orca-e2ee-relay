import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const RELAY_HOST = process.env.RELAY_HOST || "127.0.0.1";
const RELAY_PORT = Number(process.env.RELAY_PORT || 3399);
const ENV_FILE =
  process.env.RELAY_ENV_FILE || "/etc/orca-e2ee-relay/relay.env";
const CHANNELS_FILE =
  process.env.RELAY_CHANNELS_FILE ||
  "/etc/orca-e2ee-relay/channels.json";

const MAX_IDLE_POOL = 8;
const HEARTBEAT_INTERVAL_MS = 20_000;
const HEARTBEAT_TIMEOUT_MS = 65_000;
const WAIT_FOR_HOST_MS = Number(process.env.RELAY_WAIT_FOR_HOST_MS || 3_000);
const CLAIM_TIMEOUT_MS = Number(process.env.RELAY_CLAIM_TIMEOUT_MS || 5_000);
const RELOAD_INTERVAL_MS = Number(
  process.env.RELAY_RELOAD_INTERVAL_MS || 2_000
);

const BYTE_HEARTBEAT = 0x00;
const BYTE_CLAIM = 0x01;
const BYTE_READY = 0x02;

function log(msg) {
  console.log(`[${new Date().toISOString()}] ${msg}`);
}

function sha256Buf(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest();
}

function sha256Hex(str) {
  return sha256Buf(str).toString("hex");
}

function shortId(channelId) {
  return typeof channelId === "string" ? channelId.slice(0, 8) : "unknown";
}

function channelTag(ch) {
  return `${ch.label}:${ch.shortId}`;
}

function timingSafeEqualBuf(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

function timingSafeMatchStr(candidate, expectedBuf) {
  if (typeof candidate !== "string" || candidate.length === 0) return false;
  const candBuf = Buffer.from(candidate, "utf8");
  if (candBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(candBuf, expectedBuf);
}

function wsAccept(secWebSocketKey) {
  return crypto
    .createHash("sha1")
    .update(secWebSocketKey + WS_GUID, "utf8")
    .digest("base64");
}

function rejectUpgrade(socket, statusLine = "404 Not Found") {
  try {
    if (socket.writable && !socket.destroyed) {
      socket.write(
        `HTTP/1.1 ${statusLine}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`
      );
    }
  } catch {
    // ignore write error
  }
  socket.destroy();
}

function loadEnvFallback() {
  if (process.env.HOST_SECRET && process.env.CHANNEL_ID) return;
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

const LEGACY_HOST_SECRET = process.env.HOST_SECRET || "";
const LEGACY_CHANNEL_ID = process.env.CHANNEL_ID || "";

/** @type {null | {channelId:string, channelIdBuf:Buffer, label:string, shortId:string, secretHashSha256:string, secretHashBuf:Buffer, enabled:boolean, source:string, createdAt:string|null, revokedAt:string|null}} */
let legacyChannel = null;
if (LEGACY_HOST_SECRET.length >= 32 && LEGACY_CHANNEL_ID.length >= 32) {
  const hashHex = sha256Hex(LEGACY_HOST_SECRET);
  legacyChannel = {
    channelId: LEGACY_CHANNEL_ID,
    channelIdBuf: Buffer.from(LEGACY_CHANNEL_ID, "utf8"),
    label: "owner-legacy",
    shortId: shortId(LEGACY_CHANNEL_ID),
    secretHashSha256: hashHex,
    secretHashBuf: Buffer.from(hashHex, "hex"),
    enabled: true,
    source: "legacy-env",
    createdAt: null,
    revokedAt: null,
  };
}

const startedAt = Date.now();
let nextConnId = 1;
let activeBridges = 0;
let totalBridges = 0;

/** @type {Map<string, Array<{id:number, channelId:string, tag:string, secretHashSha256:string, sock:import("node:net").Socket, state:string, lastPongAt:number, heartbeatTimer:NodeJS.Timeout|null, detachIdle:(() => void)|null}>>} */
const idlePools = new Map();

/** @type {Map<string, Array<{tryAssign:(entry:any) => boolean, cancel:() => void}>>} */
const channelWaiters = new Map();

/** @type {Map<string, {activeBridges:number, totalBridges:number}>} */
const channelStats = new Map();

/** @type {Array<{channelId:string, channelIdBuf:Buffer, label:string, shortId:string, secretHashSha256:string, secretHashBuf:Buffer, enabled:boolean, source:string, createdAt:string|null, revokedAt:string|null}>} */
let channelsList = [];
/** @type {Map<string, typeof channelsList[number]>} */
let channelsById = new Map();

let lastChannelsFileSig = null;

function getIdlePool(channelId) {
  let pool = idlePools.get(channelId);
  if (!pool) {
    pool = [];
    idlePools.set(channelId, pool);
  }
  return pool;
}

function getWaiters(channelId) {
  let list = channelWaiters.get(channelId);
  if (!list) {
    list = [];
    channelWaiters.set(channelId, list);
  }
  return list;
}

function getChannelStats(channelId) {
  let st = channelStats.get(channelId);
  if (!st) {
    st = { activeBridges: 0, totalBridges: 0 };
    channelStats.set(channelId, st);
  }
  return st;
}

function totalIdlePoolCount() {
  let total = 0;
  for (const pool of idlePools.values()) {
    total += pool.length;
  }
  return total;
}

function dropIdleAndWaitersForChannel(channelId, tag, reason) {
  let droppedHosts = 0;
  const pool = idlePools.get(channelId);
  if (pool && pool.length > 0) {
    for (const entry of pool.splice(0)) {
      entry.state = "REVOKED";
      if (entry.detachIdle) {
        entry.detachIdle();
        entry.detachIdle = null;
      }
      entry.sock.destroy();
      droppedHosts++;
    }
  }
  const waiters = channelWaiters.get(channelId);
  let droppedWaiters = 0;
  if (waiters && waiters.length > 0) {
    for (const w of waiters.splice(0)) {
      w.cancel();
      droppedWaiters++;
    }
  }
  if (droppedHosts > 0 || droppedWaiters > 0) {
    log(
      `channel [${tag}] ${reason}; dropped ${droppedHosts} idle host(s), cancelled ${droppedWaiters} waiter(s)`
    );
  }
}

function parseManagedChannelsFile(filePath) {
  const raw = fs.readFileSync(filePath, "utf8");
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.channels)) {
    throw new Error("invalid channels.json structure");
  }
  const out = [];
  const seen = new Set();
  for (const item of parsed.channels) {
    if (!item || typeof item !== "object") continue;
    const cid = typeof item.channelId === "string" ? item.channelId.trim() : "";
    const hash =
      typeof item.secretHashSha256 === "string"
        ? item.secretHashSha256.trim().toLowerCase()
        : "";
    const label =
      typeof item.label === "string" && item.label.trim()
        ? item.label.trim()
        : `ch-${shortId(cid)}`;
    if (cid.length < 32 || !/^[0-9a-f]{64}$/.test(hash)) {
      log(`skipping malformed channel entry [${label}] in channels.json`);
      continue;
    }
    if (seen.has(cid)) continue;
    seen.add(cid);
    const enabled = item.enabled === true && !item.revokedAt;
    out.push({
      channelId: cid,
      channelIdBuf: Buffer.from(cid, "utf8"),
      label,
      shortId: shortId(cid),
      secretHashSha256: hash,
      secretHashBuf: Buffer.from(hash, "hex"),
      enabled,
      source: "managed",
      createdAt: typeof item.createdAt === "string" ? item.createdAt : null,
      revokedAt: typeof item.revokedAt === "string" ? item.revokedAt : null,
    });
  }
  return out;
}

function applyRegistrySnapshot(managedEntries, isInitial) {
  const prevById = channelsById;
  const nextList = [];
  const nextById = new Map();

  for (const ch of managedEntries) {
    nextList.push(ch);
    nextById.set(ch.channelId, ch);
  }
  if (legacyChannel && !nextById.has(legacyChannel.channelId)) {
    nextList.push(legacyChannel);
    nextById.set(legacyChannel.channelId, legacyChannel);
  }

  channelsList = nextList;
  channelsById = nextById;

  if (!isInitial) {
    for (const [cid, prevCh] of prevById.entries()) {
      const nextCh = nextById.get(cid);
      if (!nextCh) {
        dropIdleAndWaitersForChannel(cid, channelTag(prevCh), "removed");
      } else if (!nextCh.enabled && prevCh.enabled) {
        dropIdleAndWaitersForChannel(cid, channelTag(nextCh), "revoked");
      } else if (nextCh.secretHashSha256 !== prevCh.secretHashSha256) {
        dropIdleAndWaitersForChannel(cid, channelTag(nextCh), "secret_rotated");
      }
    }
  }
}

function maybeReloadChannels(isInitial = false) {
  let sig = "missing";
  let exists = false;
  try {
    const st = fs.statSync(CHANNELS_FILE);
    exists = true;
    sig = `${st.ino}:${st.mtimeMs}:${st.size}`;
  } catch (err) {
    if (err && err.code !== "ENOENT") {
      log(`channels.json stat error: ${err.code || err.message}`);
      return;
    }
  }

  if (!isInitial && sig === lastChannelsFileSig) {
    return;
  }

  if (!exists) {
    lastChannelsFileSig = sig;
    applyRegistrySnapshot([], isInitial);
    if (!isInitial) {
      log(
        `channels.json absent; active registry has ${channelsList.length} channel(s)`
      );
    }
    return;
  }

  try {
    const managed = parseManagedChannelsFile(CHANNELS_FILE);
    lastChannelsFileSig = sig;
    applyRegistrySnapshot(managed, isInitial);
    const enabledCount = channelsList.filter((c) => c.enabled).length;
    log(
      `${isInitial ? "loaded" : "reloaded"} channels.json (managed=${managed.length}, total=${channelsList.length}, enabled=${enabledCount})`
    );
  } catch (err) {
    log(
      `failed to parse channels.json (keeping previous registry): ${err instanceof Error ? err.message : String(err)}`
    );
    if (isInitial) {
      applyRegistrySnapshot([], true);
    }
  }
}

maybeReloadChannels(true);

if (channelsList.length === 0 && !fs.existsSync(CHANNELS_FILE)) {
  console.error(
    `[${new Date().toISOString()}] fatal: missing legacy relay.env secrets and no channels.json found`
  );
  process.exit(1);
}

const reloadTimer = setInterval(() => {
  maybeReloadChannels(false);
}, RELOAD_INTERVAL_MS);
reloadTimer.unref();

function findChannelById(candidateId) {
  if (typeof candidateId !== "string" || candidateId.length === 0) return null;
  let matched = null;
  for (const ch of channelsList) {
    if (timingSafeMatchStr(candidateId, ch.channelIdBuf)) {
      matched = ch;
    }
  }
  return matched;
}

function findChannelBySecret(candidateSecret) {
  if (typeof candidateSecret !== "string" || candidateSecret.length === 0) {
    return null;
  }
  const candHashBuf = sha256Buf(candidateSecret);
  let matched = null;
  for (const ch of channelsList) {
    if (timingSafeEqualBuf(candHashBuf, ch.secretHashBuf)) {
      matched = ch;
    }
  }
  return matched;
}

function removeFromIdlePool(entry) {
  const pool = idlePools.get(entry.channelId);
  if (pool) {
    const idx = pool.indexOf(entry);
    if (idx !== -1) pool.splice(idx, 1);
  }
  if (entry.detachIdle) {
    entry.detachIdle();
    entry.detachIdle = null;
  }
}

function attachIdle(entry) {
  entry.state = "IDLE";
  entry.lastPongAt = Date.now();
  const { sock, channelId, tag } = entry;
  const pool = getIdlePool(channelId);

  const onData = (chunk) => {
    if (entry.state !== "IDLE") return;
    for (let i = 0; i < chunk.length; i++) {
      if (chunk[i] === BYTE_HEARTBEAT) {
        entry.lastPongAt = Date.now();
      } else {
        log(
          `host#${entry.id} [${tag}] unexpected idle byte 0x${chunk[i].toString(16)}, dropping`
        );
        removeFromIdlePool(entry);
        sock.destroy();
        return;
      }
    }
  };

  const onGone = () => {
    if (entry.state !== "IDLE") return;
    entry.state = "CLOSED";
    removeFromIdlePool(entry);
    sock.destroy();
    log(
      `host#${entry.id} [${tag}] disconnected while idle (pool=${getIdlePool(channelId).length})`
    );
  };

  const timer = setInterval(() => {
    if (entry.state !== "IDLE") return;
    if (sock.destroyed || !sock.writable) {
      onGone();
      return;
    }
    if (Date.now() - entry.lastPongAt > HEARTBEAT_TIMEOUT_MS) {
      log(`host#${entry.id} [${tag}] heartbeat timeout, dropping`);
      onGone();
      return;
    }
    try {
      sock.write(Buffer.from([BYTE_HEARTBEAT]));
    } catch {
      onGone();
    }
  }, HEARTBEAT_INTERVAL_MS);
  timer.unref();

  entry.heartbeatTimer = timer;
  entry.detachIdle = () => {
    clearInterval(timer);
    entry.heartbeatTimer = null;
    sock.off("data", onData);
    sock.off("close", onGone);
    sock.off("end", onGone);
    sock.off("error", onGone);
  };

  sock.on("data", onData);
  sock.on("close", onGone);
  sock.on("end", onGone);
  sock.on("error", onGone);

  pool.push(entry);
  while (pool.length > MAX_IDLE_POOL) {
    const oldest = pool.shift();
    if (oldest) {
      oldest.state = "EVICTED";
      if (oldest.detachIdle) {
        oldest.detachIdle();
        oldest.detachIdle = null;
      }
      oldest.sock.destroy();
      log(`host#${oldest.id} [${oldest.tag}] evicted (pool>${MAX_IDLE_POOL})`);
    }
  }
}

function deliverOrPoolHost(entry) {
  const waiters = getWaiters(entry.channelId);
  while (waiters.length > 0) {
    const waiter = waiters.shift();
    if (waiter && waiter.tryAssign(entry)) {
      return;
    }
  }
  attachIdle(entry);
}

function popLiveHost(channelId) {
  const pool = idlePools.get(channelId);
  if (!pool) return null;
  while (pool.length > 0) {
    const entry = pool.shift();
    if (!entry) break;
    if (entry.detachIdle) {
      entry.detachIdle();
      entry.detachIdle = null;
    }
    if (entry.sock.writable && !entry.sock.destroyed) {
      return entry;
    }
    entry.sock.destroy();
  }
  return null;
}

function waitForHost(channelId, clientSock, timeoutMs) {
  return new Promise((resolve) => {
    const waiters = getWaiters(channelId);
    let settled = false;
    const finish = (entry) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const idx = waiters.indexOf(waiter);
      if (idx !== -1) waiters.splice(idx, 1);
      clientSock.off("close", onClientGone);
      clientSock.off("error", onClientGone);
      clientSock.off("end", onClientGone);
      resolve(entry);
    };

    const onClientGone = () => finish(null);

    const timer = setTimeout(() => finish(null), timeoutMs);
    timer.unref();

    const waiter = {
      tryAssign(entry) {
        if (
          settled ||
          entry.channelId !== channelId ||
          clientSock.destroyed ||
          !clientSock.writable
        ) {
          finish(null);
          return false;
        }
        finish(entry);
        return true;
      },
      cancel() {
        finish(null);
      },
    };

    waiters.push(waiter);
    clientSock.on("close", onClientGone);
    clientSock.on("error", onClientGone);
    clientSock.on("end", onClientGone);
  });
}

function handleHostUpgrade(req, hostSock, head, secKey, explicitChannelId) {
  maybeReloadChannels(false);

  const auth = req.headers["x-relay-auth"];
  if (typeof auth !== "string" || auth.length === 0) {
    log("host upgrade rejected (401, missing_auth)");
    rejectUpgrade(hostSock, "401 Unauthorized");
    return;
  }

  let ch = null;
  if (explicitChannelId) {
    ch = findChannelById(explicitChannelId);
    if (!ch) {
      log("host upgrade rejected (404, unknown_channel)");
      rejectUpgrade(hostSock, "404 Not Found");
      return;
    }
    if (!ch.enabled) {
      log(`host upgrade rejected (401, channel_disabled, target=${channelTag(ch)})`);
      rejectUpgrade(hostSock, "401 Unauthorized");
      return;
    }
    if (!timingSafeEqualBuf(sha256Buf(auth), ch.secretHashBuf)) {
      log(`host upgrade rejected (401, secret_channel_mismatch, target=${channelTag(ch)})`);
      rejectUpgrade(hostSock, "401 Unauthorized");
      return;
    }
  } else {
    ch = findChannelBySecret(auth);
    if (!ch) {
      log("host upgrade rejected (401, invalid_secret)");
      rejectUpgrade(hostSock, "401 Unauthorized");
      return;
    }
    if (!ch.enabled) {
      log(`host upgrade rejected (401, channel_disabled, target=${channelTag(ch)})`);
      rejectUpgrade(hostSock, "401 Unauthorized");
      return;
    }
  }

  const accept = wsAccept(secKey);
  hostSock.setTimeout(0);
  hostSock.setNoDelay(true);
  hostSock.setKeepAlive(true, 15_000);

  try {
    hostSock.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
  } catch {
    hostSock.destroy();
    return;
  }

  const tag = channelTag(ch);
  const entry = {
    id: nextConnId++,
    channelId: ch.channelId,
    tag,
    secretHashSha256: ch.secretHashSha256,
    sock: hostSock,
    state: "NEW",
    lastPongAt: Date.now(),
    heartbeatTimer: null,
    detachIdle: null,
  };

  if (head && head.length > 0) {
    for (let i = 0; i < head.length; i++) {
      if (head[i] !== BYTE_HEARTBEAT) {
        hostSock.destroy();
        return;
      }
    }
  }

  deliverOrPoolHost(entry);
  const st = getChannelStats(ch.channelId);
  log(
    `host#${entry.id} [${tag}] connected (pool=${getIdlePool(ch.channelId).length}, active=${st.activeBridges})`
  );
}

async function handleClientUpgrade(req, clientSock, head, secKey, token) {
  maybeReloadChannels(false);

  const ch = findChannelById(token);
  if (!ch) {
    log("client upgrade rejected (404, unknown_channel)");
    rejectUpgrade(clientSock, "404 Not Found");
    return;
  }
  if (!ch.enabled) {
    log(`client upgrade rejected (401, channel_disabled, target=${channelTag(ch)})`);
    rejectUpgrade(clientSock, "401 Unauthorized");
    return;
  }

  const channelId = ch.channelId;
  const tag = channelTag(ch);

  clientSock.setTimeout(0);
  clientSock.setNoDelay(true);
  clientSock.setKeepAlive(true, 15_000);
  clientSock.pause();

  let clientGone = false;
  const markClientGone = () => {
    clientGone = true;
  };
  clientSock.on("close", markClientGone);
  clientSock.on("error", markClientGone);
  clientSock.on("end", markClientGone);

  let hostEntry = popLiveHost(channelId);
  if (!hostEntry && !clientGone) {
    hostEntry = await waitForHost(channelId, clientSock, WAIT_FOR_HOST_MS);
  }

  clientSock.off("close", markClientGone);
  clientSock.off("error", markClientGone);
  clientSock.off("end", markClientGone);

  maybeReloadChannels(false);
  const currentCh = channelsById.get(channelId);
  if (!currentCh || !currentCh.enabled) {
    if (hostEntry) hostEntry.sock.destroy();
    rejectUpgrade(clientSock, "401 Unauthorized");
    return;
  }

  if (clientGone || clientSock.destroyed || !clientSock.writable) {
    if (
      hostEntry &&
      hostEntry.sock.writable &&
      !hostEntry.sock.destroyed &&
      hostEntry.secretHashSha256 === currentCh.secretHashSha256
    ) {
      deliverOrPoolHost(hostEntry);
    } else if (hostEntry) {
      hostEntry.sock.destroy();
    }
    clientSock.destroy();
    return;
  }

  if (!hostEntry) {
    log(
      `client [${tag}] rejected: 503 no host available (pool=${getIdlePool(channelId).length})`
    );
    rejectUpgrade(clientSock, "503 Service Unavailable");
    return;
  }

  if (hostEntry.channelId !== channelId) {
    // Defense-in-depth invariant guard
    hostEntry.sock.destroy();
    rejectUpgrade(clientSock, "500 Internal Server Error");
    return;
  }

  const hostSock = hostEntry.sock;
  hostEntry.state = "CLAIMING";
  let claimDone = false;

  const cleanupClaim = () => {
    clearTimeout(claimTimer);
    hostSock.off("data", onClaimData);
    hostSock.off("close", onHostGone);
    hostSock.off("end", onHostGone);
    hostSock.off("error", onHostGone);
    clientSock.off("close", onClientGoneDuringClaim);
    clientSock.off("end", onClientGoneDuringClaim);
    clientSock.off("error", onClientGoneDuringClaim);
  };

  const failClaim = (reason) => {
    if (claimDone) return;
    claimDone = true;
    cleanupClaim();
    log(`host#${hostEntry.id} [${tag}] claim failed: ${reason}`);
    rejectUpgrade(clientSock, "502 Bad Gateway");
    hostSock.destroy();
  };

  const onHostGone = () => failClaim("host_disconnected");
  const onClientGoneDuringClaim = () => {
    if (claimDone) return;
    claimDone = true;
    cleanupClaim();
    hostSock.destroy();
    clientSock.destroy();
  };

  const onClaimData = (chunk) => {
    if (claimDone) return;
    let idx = 0;
    while (idx < chunk.length && chunk[idx] === BYTE_HEARTBEAT) {
      idx++;
    }
    if (idx >= chunk.length) {
      return;
    }

    const status = chunk[idx];
    const trailing = chunk.subarray(idx + 1);
    claimDone = true;
    cleanupClaim();

    if (status !== BYTE_READY) {
      log(
        `host#${hostEntry.id} [${tag}] returned non-ready status 0x${status.toString(16)}`
      );
      rejectUpgrade(clientSock, "502 Bad Gateway");
      hostSock.destroy();
      return;
    }

    if (clientSock.destroyed || !clientSock.writable) {
      hostSock.destroy();
      return;
    }

    const clientAccept = wsAccept(secKey);
    try {
      clientSock.write(
        `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${clientAccept}\r\n\r\n`
      );
      if (head && head.length > 0) {
        hostSock.write(head);
      }
      if (trailing.length > 0) {
        clientSock.write(trailing);
      }
    } catch {
      hostSock.destroy();
      clientSock.destroy();
      return;
    }

    const st = getChannelStats(channelId);
    hostEntry.state = "BRIDGED";
    activeBridges++;
    totalBridges++;
    st.activeBridges++;
    st.totalBridges++;
    log(
      `bridge opened [${tag}] via host#${hostEntry.id} (pool=${getIdlePool(channelId).length}, chActive=${st.activeBridges}, active=${activeBridges}, total=${totalBridges})`
    );

    let tornDown = false;
    const teardown = () => {
      if (tornDown) return;
      tornDown = true;
      activeBridges = Math.max(0, activeBridges - 1);
      st.activeBridges = Math.max(0, st.activeBridges - 1);
      if (!clientSock.destroyed) clientSock.destroy();
      if (!hostSock.destroyed) hostSock.destroy();
      log(
        `bridge closed [${tag}] via host#${hostEntry.id} (pool=${getIdlePool(channelId).length}, chActive=${st.activeBridges}, active=${activeBridges})`
      );
    };

    clientSock.on("close", teardown);
    clientSock.on("error", teardown);
    hostSock.on("close", teardown);
    hostSock.on("error", teardown);

    clientSock.resume();
    clientSock.pipe(hostSock);
    hostSock.pipe(clientSock);
  };

  const claimTimer = setTimeout(
    () => failClaim("claim_timeout"),
    CLAIM_TIMEOUT_MS
  );
  claimTimer.unref();

  hostSock.on("data", onClaimData);
  hostSock.on("close", onHostGone);
  hostSock.on("end", onHostGone);
  hostSock.on("error", onHostGone);
  clientSock.on("close", onClientGoneDuringClaim);
  clientSock.on("end", onClientGoneDuringClaim);
  clientSock.on("error", onClientGoneDuringClaim);

  try {
    hostSock.write(Buffer.from([BYTE_CLAIM]));
  } catch {
    failClaim("claim_write_error");
  }
}

const server = http.createServer((req, res) => {
  let pathname = "";
  try {
    pathname = new URL(req.url || "/", "http://127.0.0.1").pathname;
  } catch {
    res.writeHead(404, { "Content-Length": "0" });
    res.end();
    return;
  }

  const remote = req.socket.remoteAddress || "";
  const isLoopback =
    remote === "127.0.0.1" || remote === "::ffff:127.0.0.1" || remote === "::1";
  const hasProxyHeader = Boolean(
    req.headers["x-forwarded-for"] ||
      req.headers["forwarded"] ||
      req.headers["x-real-ip"]
  );

  if (
    req.method === "GET" &&
    pathname === "/internal-health" &&
    isLoopback &&
    !hasProxyHeader
  ) {
    maybeReloadChannels(false);
    const body = JSON.stringify({
      ok: true,
      idleHostPool: totalIdlePoolCount(),
      activeBridges,
      totalBridges,
      uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
      channels: channelsList.map((ch) => {
        const st = getChannelStats(ch.channelId);
        return {
          label: ch.label,
          channelPrefix: ch.shortId,
          enabled: ch.enabled,
          source: ch.source,
          idleHostPool: getIdlePool(ch.channelId).length,
          activeBridges: st.activeBridges,
          totalBridges: st.totalBridges,
        };
      }),
    });
    res.writeHead(200, {
      "Content-Type": "application/json",
      "Content-Length": Buffer.byteLength(body),
      "Cache-Control": "no-store",
    });
    res.end(body);
    return;
  }

  const clientPrefix = "/orca-e2ee-relay/c/";
  if (pathname.startsWith(clientPrefix)) {
    maybeReloadChannels(false);
    const token = pathname.slice(clientPrefix.length);
    if (token && !token.includes("/")) {
      const ch = findChannelById(token);
      if (ch && !ch.enabled) {
        res.writeHead(401, { "Content-Length": "0" });
        res.end();
        return;
      }
    }
  }

  res.writeHead(404, { "Content-Length": "0" });
  res.end();
});

server.on("upgrade", (req, socket, head) => {
  let urlObj = null;
  try {
    urlObj = new URL(req.url || "/", "http://127.0.0.1");
  } catch {
    rejectUpgrade(socket, "404 Not Found");
    return;
  }
  const pathname = urlObj.pathname;

  const upgradeHeader = (req.headers.upgrade || "").toLowerCase();
  const secKey = req.headers["sec-websocket-key"];
  if (
    req.method !== "GET" ||
    upgradeHeader !== "websocket" ||
    typeof secKey !== "string" ||
    secKey.trim().length === 0
  ) {
    rejectUpgrade(socket, "404 Not Found");
    return;
  }

  if (pathname === "/orca-e2ee-relay/host") {
    const headerChannel =
      typeof req.headers["x-relay-channel"] === "string"
        ? req.headers["x-relay-channel"].trim()
        : "";
    const queryChannel = (urlObj.searchParams.get("channel") || "").trim();
    const explicitChannelId = headerChannel || queryChannel || null;
    handleHostUpgrade(req, socket, head, secKey.trim(), explicitChannelId);
    return;
  }

  const hostPrefix = "/orca-e2ee-relay/host/";
  if (pathname.startsWith(hostPrefix)) {
    const cid = pathname.slice(hostPrefix.length);
    if (!cid || cid.includes("/")) {
      rejectUpgrade(socket, "404 Not Found");
      return;
    }
    handleHostUpgrade(req, socket, head, secKey.trim(), cid);
    return;
  }

  const clientPrefix = "/orca-e2ee-relay/c/";
  if (pathname.startsWith(clientPrefix)) {
    const token = pathname.slice(clientPrefix.length);
    if (!token || token.includes("/")) {
      rejectUpgrade(socket, "404 Not Found");
      return;
    }
    void handleClientUpgrade(req, socket, head, secKey.trim(), token);
    return;
  }

  rejectUpgrade(socket, "404 Not Found");
});

server.on("clientError", (_err, socket) => {
  try {
    if (socket.writable && !socket.destroyed) {
      socket.end(
        "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
      );
    } else {
      socket.destroy();
    }
  } catch {
    socket.destroy();
  }
});

server.listen(RELAY_PORT, RELAY_HOST, () => {
  const enabledCount = channelsList.filter((c) => c.enabled).length;
  log(
    `orca-e2ee-relay listening on ${RELAY_HOST}:${RELAY_PORT} (channels=${channelsList.length}, enabled=${enabledCount})`
  );
});

function shutdown(signal) {
  log(`received ${signal}, shutting down`);
  clearInterval(reloadTimer);
  for (const waiters of channelWaiters.values()) {
    for (const w of waiters.splice(0)) w.cancel();
  }
  for (const pool of idlePools.values()) {
    for (const entry of pool.splice(0)) {
      if (entry.detachIdle) entry.detachIdle();
      entry.sock.destroy();
    }
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
