const crypto = require("node:crypto");
const http = require("node:http");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "0.0.0.0";
const PUBLIC_DIR = path.join(__dirname, "public");
const DATA_FILE = process.env.DATA_FILE
  ? path.resolve(process.env.DATA_FILE)
  : path.join(__dirname, "data", "tasks.json");
const KEY_FILE = process.env.KEY_FILE
  ? path.resolve(process.env.KEY_FILE)
  : path.join(path.dirname(DATA_FILE), ".key");

const ADMIN_PIN = process.env.ADMIN_PIN || "0728";
const ADMIN_SESSION_TTL_MS = 2 * 60 * 60 * 1000;

const MAX_BODY_BYTES = 128 * 1024;
const MAX_TASK_LENGTH = 20000;
const MAX_PASSWORD_LENGTH = 200;

const TASK_SLOTS = [
  { id: "vandhan", title: "TASK TO VANDHAN" },
  { id: "devi", title: "TASK TO DEVI" },
  { id: "lux", title: "TASK TO LUX" },
  { id: "jash", title: "TASK TO JASH" },
  { id: "dinesh", title: "TASK TO DINESH" },
  { id: "sudhin", title: "TASK TO SUDHIN" }
];

const SLOT_IDS = new Set(TASK_SLOTS.map((slot) => slot.id));

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon"
};

/** @type {Map<string, { id: string, title: string, text: string, passwordHash: string | null, passwordCipher: string | null, updatedAt: string | null, version: number }>} */
const tasksStore = new Map();
/** @type {Set<http.ServerResponse>} */
const sseClients = new Set();
/** @type {Map<string, number>} */
const adminTokens = new Map();

/** @type {Buffer} */
let encryptionKey;
let writeQueue = Promise.resolve();

async function loadOrCreateEncryptionKey() {
  try {
    const hex = (await fsp.readFile(KEY_FILE, "utf8")).trim();
    if (/^[0-9a-f]{64}$/i.test(hex)) {
      encryptionKey = Buffer.from(hex, "hex");
      return;
    }
  } catch (err) {
    if (!err || err.code !== "ENOENT") {
      throw err;
    }
  }

  encryptionKey = crypto.randomBytes(32);
  await fsp.mkdir(path.dirname(KEY_FILE), { recursive: true });
  await fsp.writeFile(KEY_FILE, encryptionKey.toString("hex"), { encoding: "utf8", mode: 0o600 });
}

function encryptSecret(plainText) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey, iv);
  const encrypted = Buffer.concat([cipher.update(plainText, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("hex")}:${tag.toString("hex")}:${encrypted.toString("hex")}`;
}

function decryptSecret(cipherText) {
  if (typeof cipherText !== "string") return null;
  const parts = cipherText.split(":");
  if (parts.length !== 3) return null;
  try {
    const [ivHex, tagHex, encHex] = parts;
    const decipher = crypto.createDecipheriv("aes-256-gcm", encryptionKey, Buffer.from(ivHex, "hex"));
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    const decrypted = Buffer.concat([decipher.update(Buffer.from(encHex, "hex")), decipher.final()]);
    return decrypted.toString("utf8");
  } catch {
    return null;
  }
}

function verifyAdminPin(pin) {
  if (typeof pin !== "string") return false;
  const expectedDigest = crypto.createHash("sha256").update(ADMIN_PIN).digest();
  const actualDigest = crypto.createHash("sha256").update(pin).digest();
  return crypto.timingSafeEqual(expectedDigest, actualDigest);
}

function getAdminTokenFromReq(req) {
  const headerToken = req.headers["x-admin-token"];
  if (typeof headerToken === "string" && headerToken) {
    return headerToken;
  }
  const auth = req.headers.authorization;
  if (typeof auth === "string" && auth.startsWith("Bearer ")) {
    return auth.slice(7).trim();
  }
  return "";
}

function isValidAdminToken(token) {
  if (!token) return false;
  const expiresAt = adminTokens.get(token);
  if (!expiresAt) return false;
  if (Date.now() > expiresAt) {
    adminTokens.delete(token);
    return false;
  }
  return true;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (typeof password !== "string" || typeof storedHash !== "string") return false;
  const parts = storedHash.split(":");
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const expected = Buffer.from(keyHex, "hex");
  const actual = crypto.scryptSync(password, salt, 64);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function toPublicTask(task) {
  const hasTask = task.text.length > 0;
  const isLocked = hasTask && Boolean(task.passwordHash);
  return {
    id: task.id,
    title: task.title,
    hasTask,
    isLocked,
    text: isLocked ? "" : task.text,
    updatedAt: task.updatedAt,
    version: task.version
  };
}

function toAdminTask(task) {
  const hasTask = task.text.length > 0;
  let password = "";
  let passwordStatus = "none";
  if (hasTask) {
    if (task.passwordCipher) {
      const decrypted = decryptSecret(task.passwordCipher);
      if (decrypted !== null) {
        password = decrypted;
        passwordStatus = "available";
      } else {
        passwordStatus = "unavailable";
      }
    } else if (task.passwordHash) {
      passwordStatus = "legacy-locked";
    }
  }
  return {
    id: task.id,
    title: task.title,
    hasTask,
    text: task.text,
    password,
    passwordStatus,
    updatedAt: task.updatedAt,
    version: task.version
  };
}

function buildDefaultState() {
  tasksStore.clear();
  for (const slot of TASK_SLOTS) {
    tasksStore.set(slot.id, {
      id: slot.id,
      title: slot.title,
      text: "",
      passwordHash: null,
      passwordCipher: null,
      updatedAt: null,
      version: 0
    });
  }
}

function getOrderedPublicTasks() {
  return TASK_SLOTS.map((slot) => toPublicTask(tasksStore.get(slot.id)));
}

function getOrderedAdminTasks() {
  return TASK_SLOTS.map((slot) => toAdminTask(tasksStore.get(slot.id)));
}

async function loadState() {
  buildDefaultState();
  try {
    const raw = await fsp.readFile(DATA_FILE, "utf8");
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object") {
      for (const slot of TASK_SLOTS) {
        const saved = parsed[slot.id];
        if (saved && typeof saved === "object") {
          const text = typeof saved.text === "string" ? saved.text.slice(0, MAX_TASK_LENGTH) : "";
          const passwordHash =
            text && typeof saved.passwordHash === "string" && saved.passwordHash.includes(":")
              ? saved.passwordHash
              : null;
          const passwordCipher =
            text && typeof saved.passwordCipher === "string" && saved.passwordCipher.split(":").length === 3
              ? saved.passwordCipher
              : null;
          tasksStore.set(slot.id, {
            id: slot.id,
            title: slot.title,
            text,
            passwordHash,
            passwordCipher,
            updatedAt: typeof saved.updatedAt === "string" ? saved.updatedAt : null,
            version: Number.isInteger(saved.version) && saved.version >= 0 ? saved.version : 0
          });
        }
      }
    }
  } catch (err) {
    if (err && err.code !== "ENOENT") {
      console.error("Failed to read existing tasks file, starting fresh:", err.message);
    }
  }
}

function persistState() {
  const snapshot = {};
  for (const slot of TASK_SLOTS) {
    snapshot[slot.id] = tasksStore.get(slot.id);
  }
  const payload = JSON.stringify(snapshot, null, 2);

  writeQueue = writeQueue.then(async () => {
    const dir = path.dirname(DATA_FILE);
    await fsp.mkdir(dir, { recursive: true });
    const tempPath = `${DATA_FILE}.${process.pid}.tmp`;
    await fsp.writeFile(tempPath, payload, "utf8");
    try {
      await fsp.rename(tempPath, DATA_FILE);
    } catch (renameErr) {
      if (renameErr && (renameErr.code === "EPERM" || renameErr.code === "EBUSY" || renameErr.code === "EACCES")) {
        await fsp.writeFile(DATA_FILE, payload, "utf8");
        await fsp.unlink(tempPath).catch(() => {});
      } else {
        throw renameErr;
      }
    }
  }).catch((err) => {
    console.error("Failed to persist tasks:", err);
  });

  return writeQueue;
}

function sendJson(res, statusCode, data) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(body)
  });
  res.end(body);
}

function broadcastSse(eventName, data) {
  const frame = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const client of sseClients) {
    if (client.writableEnded || client.destroyed) {
      sseClients.delete(client);
      continue;
    }
    try {
      client.write(frame);
    } catch {
      sseClients.delete(client);
    }
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;

    req.on("data", (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        const err = new Error("Payload too large");
        err.statusCode = 413;
        req.destroy(err);
        reject(err);
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        const err = new Error("Invalid JSON body");
        err.statusCode = 400;
        reject(err);
      }
    });

    req.on("error", (err) => {
      reject(err);
    });
  });
}

async function serveStaticFile(reqPath, method, res) {
  const normalized = reqPath === "/" ? "/index.html" : reqPath;
  const targetPath = path.resolve(PUBLIC_DIR, `.${normalized}`);
  if (!targetPath.startsWith(PUBLIC_DIR + path.sep) && targetPath !== PUBLIC_DIR) {
    res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Forbidden");
    return;
  }

  try {
    const stat = await fsp.stat(targetPath);
    if (!stat.isFile()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }
    const ext = path.extname(targetPath).toLowerCase();
    const contentType = MIME_TYPES[ext] || "application/octet-stream";
    res.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": stat.size,
      "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=300"
    });
    if (method === "HEAD") {
      res.end();
      return;
    }
    fs.createReadStream(targetPath).pipe(res);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not Found");
  }
}

async function handleRequest(req, res) {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;

  if (req.method === "GET" && pathname === "/health") {
    sendJson(res, 200, { ok: true });
    return;
  }

  if (req.method === "GET" && pathname === "/api/tasks") {
    sendJson(res, 200, { tasks: getOrderedPublicTasks() });
    return;
  }

  if (req.method === "GET" && pathname === "/api/events") {
    res.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      "Connection": "keep-alive",
      "X-Accel-Buffering": "no"
    });
    res.write(": connected\n\n");
    res.write(`event: init\ndata: ${JSON.stringify({ tasks: getOrderedPublicTasks() })}\n\n`);
    sseClients.add(res);

    req.on("close", () => {
      sseClients.delete(res);
    });
    return;
  }

  if (req.method === "POST" && pathname === "/api/admin/unlock") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, err.statusCode || 400, { error: err.message || "Bad Request" });
      return;
    }

    if (!verifyAdminPin(body.pin)) {
      sendJson(res, 403, { error: "Incorrect password" });
      return;
    }

    const token = crypto.randomBytes(24).toString("hex");
    adminTokens.set(token, Date.now() + ADMIN_SESSION_TTL_MS);
    sendJson(res, 200, {
      token,
      tasks: getOrderedAdminTasks()
    });
    return;
  }

  if (req.method === "GET" && pathname === "/api/admin/tasks") {
    const token = getAdminTokenFromReq(req);
    if (!isValidAdminToken(token)) {
      sendJson(res, 401, { error: "Admin authorization required" });
      return;
    }
    sendJson(res, 200, { tasks: getOrderedAdminTasks() });
    return;
  }

  if (req.method === "POST" && pathname === "/api/admin/logout") {
    const token = getAdminTokenFromReq(req);
    if (token) {
      adminTokens.delete(token);
    }
    sendJson(res, 200, { ok: true });
    return;
  }

  const unlockMatch = pathname.match(/^\/api\/tasks\/([a-z]+)\/unlock$/);
  if (unlockMatch && req.method === "POST") {
    const taskId = unlockMatch[1];
    if (!SLOT_IDS.has(taskId)) {
      sendJson(res, 404, { error: "Task box not found" });
      return;
    }

    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, err.statusCode || 400, { error: err.message || "Bad Request" });
      return;
    }

    const current = tasksStore.get(taskId);
    if (!current.text) {
      sendJson(res, 404, { error: "No task submitted in this box yet" });
      return;
    }

    if (current.passwordHash) {
      if (typeof body.password !== "string" || !body.password) {
        sendJson(res, 400, { error: "Enter the password to view this task" });
        return;
      }
      if (!verifyPassword(body.password, current.passwordHash)) {
        sendJson(res, 403, { error: "Incorrect password. Try again." });
        return;
      }
    }

    sendJson(res, 200, {
      task: {
        id: current.id,
        title: current.title,
        hasTask: true,
        isLocked: false,
        text: current.text,
        updatedAt: current.updatedAt,
        version: current.version
      }
    });
    return;
  }

  const taskMatch = pathname.match(/^\/api\/tasks\/([a-z]+)$/);
  if (taskMatch && (req.method === "PUT" || req.method === "POST")) {
    const taskId = taskMatch[1];
    if (!SLOT_IDS.has(taskId)) {
      sendJson(res, 404, { error: "Task box not found" });
      return;
    }

    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, err.statusCode || 400, { error: err.message || "Bad Request" });
      return;
    }

    if (typeof body.text !== "string") {
      sendJson(res, 400, { error: "Field 'text' must be a string" });
      return;
    }

    const cleanedText = body.text.replace(/\r\n/g, "\n").trim();
    if (cleanedText.length > MAX_TASK_LENGTH) {
      sendJson(res, 400, { error: `Task text cannot exceed ${MAX_TASK_LENGTH} characters` });
      return;
    }

    const current = tasksStore.get(taskId);
    if (current.text.length > 0 && current.passwordHash) {
      if (typeof body.currentPassword !== "string" || !verifyPassword(body.currentPassword, current.passwordHash)) {
        sendJson(res, 403, { error: "Unlock with the current password before editing or clearing" });
        return;
      }
    }

    let nextPasswordHash = null;
    let nextPasswordCipher = null;
    if (cleanedText.length > 0) {
      if (typeof body.password !== "string" || body.password.length === 0) {
        sendJson(res, 400, { error: "Please enter a password to lock this task" });
        return;
      }
      if (body.password.length > MAX_PASSWORD_LENGTH) {
        sendJson(res, 400, { error: `Password cannot exceed ${MAX_PASSWORD_LENGTH} characters` });
        return;
      }
      nextPasswordHash = hashPassword(body.password);
      nextPasswordCipher = encryptSecret(body.password);
    }

    const updated = {
      id: current.id,
      title: current.title,
      text: cleanedText,
      passwordHash: nextPasswordHash,
      passwordCipher: nextPasswordCipher,
      updatedAt: cleanedText ? new Date().toISOString() : null,
      version: current.version + 1
    };

    tasksStore.set(taskId, updated);
    await persistState();

    const publicTask = toPublicTask(updated);
    broadcastSse("task-updated", { task: publicTask });
    sendJson(res, 200, { task: publicTask });
    return;
  }

  if (req.method === "GET" || req.method === "HEAD") {
    await serveStaticFile(pathname, req.method, res);
    return;
  }

  sendJson(res, 405, { error: "Method Not Allowed" });
}

function getLanAddresses() {
  const addresses = [];
  const interfaces = os.networkInterfaces();
  for (const entries of Object.values(interfaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family === "IPv4" && !entry.internal) {
        addresses.push(entry.address);
      }
    }
  }
  return addresses;
}

async function startServer() {
  await loadOrCreateEncryptionKey();
  await loadState();

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      console.error("Unhandled request error:", err);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "Internal Server Error" });
      } else if (!res.writableEnded) {
        res.end();
      }
    });
  });

  const heartbeatTimer = setInterval(() => {
    for (const client of sseClients) {
      if (client.writableEnded || client.destroyed) {
        sseClients.delete(client);
        continue;
      }
      try {
        client.write(": ping\n\n");
      } catch {
        sseClients.delete(client);
      }
    }
    const now = Date.now();
    for (const [token, expiresAt] of adminTokens.entries()) {
      if (now > expiresAt) {
        adminTokens.delete(token);
      }
    }
  }, 20000);
  heartbeatTimer.unref();

  server.listen(PORT, HOST, () => {
    console.log(`Live Task Board running on http://localhost:${PORT}`);
    for (const ip of getLanAddresses()) {
      console.log(`LAN / Friends link (same network): http://${ip}:${PORT}`);
    }
  });
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
