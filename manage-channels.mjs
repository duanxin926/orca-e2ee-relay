#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const CHANNELS_FILE =
  process.env.RELAY_CHANNELS_FILE ||
  "/etc/orca-e2ee-relay/channels.json";

const LABEL_RE = /^[a-zA-Z0-9._-]{1,64}$/;

function sha256Hex(secret) {
  return crypto.createHash("sha256").update(secret, "utf8").digest("hex");
}

function usage(exitCode = 1) {
  console.error(
    [
      "Usage:",
      "  manage-channels.mjs list [--json]",
      "  manage-channels.mjs add <label> [--json]",
      "  manage-channels.mjs revoke <label-or-channelId> [--json]",
      "  manage-channels.mjs rotate <label-or-channelId> [--json]",
    ].join("\n")
  );
  process.exit(exitCode);
}

function loadRegistry() {
  if (!fs.existsSync(CHANNELS_FILE)) {
    return { version: 1, channels: [] };
  }
  const raw = fs.readFileSync(CHANNELS_FILE, "utf8");
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.channels)) {
    throw new Error(`Invalid registry format in ${CHANNELS_FILE}`);
  }
  return {
    version: typeof parsed.version === "number" ? parsed.version : 1,
    channels: parsed.channels,
  };
}

function saveRegistryAtomic(registry) {
  const dir = path.dirname(CHANNELS_FILE);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${CHANNELS_FILE}.tmp.${process.pid}.${crypto
    .randomBytes(4)
    .toString("hex")}`;
  const payload = JSON.stringify(
    { version: 1, channels: registry.channels },
    null,
    2
  ) + "\n";
  fs.writeFileSync(tmpPath, payload, { encoding: "utf8", mode: 0o600 });
  fs.chmodSync(tmpPath, 0o600);
  fs.renameSync(tmpPath, CHANNELS_FILE);
}

function findChannel(registry, target) {
  return registry.channels.find(
    (ch) => ch.label === target || ch.channelId === target
  );
}

const rawArgs = process.argv.slice(2);
const jsonMode = rawArgs.includes("--json");
const args = rawArgs.filter((a) => a !== "--json");

const cmd = args[0];
if (!cmd || cmd === "-h" || cmd === "--help") {
  usage(cmd ? 0 : 1);
}

if (cmd === "list") {
  const registry = loadRegistry();
  const rows = registry.channels.map((ch) => ({
    label: ch.label,
    channelPrefix:
      typeof ch.channelId === "string" ? ch.channelId.slice(0, 8) : "",
    enabled: ch.enabled === true && !ch.revokedAt,
    createdAt: ch.createdAt || null,
    revokedAt: ch.revokedAt || null,
  }));
  if (jsonMode) {
    console.log(JSON.stringify({ version: registry.version, channels: rows }, null, 2));
  } else if (rows.length === 0) {
    console.log("No managed channels configured.");
  } else {
    console.log(
      "LABEL".padEnd(20) +
        "CHANNEL_PREFIX".padEnd(16) +
        "ENABLED".padEnd(10) +
        "CREATED_AT".padEnd(26) +
        "REVOKED_AT"
    );
    for (const r of rows) {
      console.log(
        String(r.label).padEnd(20) +
          String(r.channelPrefix).padEnd(16) +
          String(r.enabled).padEnd(10) +
          String(r.createdAt || "-").padEnd(26) +
          String(r.revokedAt || "-")
      );
    }
  }
  process.exit(0);
}

if (cmd === "add") {
  const label = (args[1] || "").trim();
  if (!label || !LABEL_RE.test(label) || label === "owner-legacy") {
    console.error(
      "Error: invalid label (use 1-64 chars of [a-zA-Z0-9._-], not 'owner-legacy')."
    );
    process.exit(1);
  }
  const registry = loadRegistry();
  if (registry.channels.some((ch) => ch.label === label)) {
    console.error(`Error: channel with label '${label}' already exists.`);
    process.exit(1);
  }

  const channelId = crypto.randomBytes(32).toString("hex");
  const hostSecret = crypto.randomBytes(32).toString("hex");
  const secretHashSha256 = sha256Hex(hostSecret);
  const nowIso = new Date().toISOString();

  registry.channels.push({
    channelId,
    label,
    secretHashSha256,
    enabled: true,
    createdAt: nowIso,
    revokedAt: null,
  });
  saveRegistryAtomic(registry);

  if (jsonMode) {
    console.log(
      JSON.stringify(
        {
          label,
          channelId,
          hostSecret,
          createdAt: nowIso,
        },
        null,
        2
      )
    );
  } else {
    console.log(`Created channel '${label}' (shown ONCE; secret is stored hashed on server):`);
    console.log(`CHANNEL_ID=${channelId}`);
    console.log(`HOST_SECRET=${hostSecret}`);
    console.log(`CREATED_AT=${nowIso}`);
  }
  process.exit(0);
}

if (cmd === "revoke") {
  const target = (args[1] || "").trim();
  if (!target) usage(1);
  const registry = loadRegistry();
  const ch = findChannel(registry, target);
  if (!ch) {
    console.error(`Error: channel '${target}' not found.`);
    process.exit(1);
  }
  const nowIso = new Date().toISOString();
  ch.enabled = false;
  ch.revokedAt = nowIso;
  saveRegistryAtomic(registry);

  const prefix = ch.channelId.slice(0, 8);
  if (jsonMode) {
    console.log(
      JSON.stringify(
        { label: ch.label, channelPrefix: prefix, enabled: false, revokedAt: nowIso },
        null,
        2
      )
    );
  } else {
    console.log(`Revoked channel '${ch.label}' (${prefix}...) at ${nowIso}`);
  }
  process.exit(0);
}

if (cmd === "rotate") {
  const target = (args[1] || "").trim();
  if (!target) usage(1);
  const registry = loadRegistry();
  const ch = findChannel(registry, target);
  if (!ch) {
    console.error(`Error: channel '${target}' not found.`);
    process.exit(1);
  }
  const hostSecret = crypto.randomBytes(32).toString("hex");
  ch.secretHashSha256 = sha256Hex(hostSecret);
  saveRegistryAtomic(registry);

  const prefix = ch.channelId.slice(0, 8);
  if (jsonMode) {
    console.log(
      JSON.stringify(
        {
          label: ch.label,
          channelPrefix: prefix,
          enabled: ch.enabled === true && !ch.revokedAt,
          hostSecret,
        },
        null,
        2
      )
    );
  } else {
    console.log(
      `Rotated HOST_SECRET for '${ch.label}' (${prefix}..., shown ONCE; channelId unchanged):`
    );
    console.log(`HOST_SECRET=${hostSecret}`);
    if (ch.enabled !== true || ch.revokedAt) {
      console.log("Warning: channel is currently revoked/disabled.");
    }
  }
  process.exit(0);
}

usage(1);
