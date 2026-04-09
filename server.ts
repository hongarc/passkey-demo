import express from "express";
import crypto from "node:crypto";
import { Database } from "bun:sqlite";

const app = express();
app.use(express.json());

// ============================================================
// Database
// ============================================================
const db = new Database("biometric.db");
db.run("PRAGMA journal_mode = WAL");

db.run(`CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  createdAt TEXT DEFAULT (datetime('now'))
)`);

db.run(`CREATE TABLE IF NOT EXISTS credentials (
  credentialId TEXT PRIMARY KEY,
  userId TEXT NOT NULL,
  publicKey TEXT NOT NULL,
  deviceName TEXT DEFAULT 'unknown',
  lastUsedAt TEXT,
  createdAt TEXT DEFAULT (datetime('now'))
)`);

db.run(`CREATE TABLE IF NOT EXISTS challenges (
  key TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  expiresAt INTEGER NOT NULL,
  createdAt TEXT DEFAULT (datetime('now'))
)`);

db.run(`CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  userId TEXT NOT NULL,
  credentialId TEXT,
  loginMethod TEXT NOT NULL,
  deviceId TEXT,
  expiresAt INTEGER NOT NULL,
  createdAt TEXT DEFAULT (datetime('now'))
)`);

db.run(`CREATE TABLE IF NOT EXISTS prompt_dismissals (
  userId TEXT NOT NULL,
  deviceId TEXT NOT NULL,
  count INTEGER DEFAULT 0,
  lastDismissedAt TEXT DEFAULT (datetime('now')),
  PRIMARY KEY (userId, deviceId)
)`);

db.run(`CREATE TABLE IF NOT EXISTS login_activity (
  id TEXT PRIMARY KEY,
  userId TEXT NOT NULL,
  method TEXT NOT NULL,
  success INTEGER NOT NULL,
  deviceId TEXT,
  credentialId TEXT,
  detail TEXT,
  createdAt TEXT DEFAULT (datetime('now'))
)`);

// Seed demo user
db.run(
  `INSERT OR IGNORE INTO users (id, email, password) VALUES (?, ?, ?)`,
  ["user-demo-001", "demo@everfit.io", "password123"],
);

// ============================================================
// Helpers
// ============================================================
type Session = {
  token: string;
  userId: string;
  credentialId: string | null;
  loginMethod: string;
  deviceId: string | null;
  expiresAt: number;
};

function getSession(req: express.Request): Session | null {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) return null;
  const token = auth.slice(7);
  const session = db.query("SELECT * FROM sessions WHERE token = ?").get(token) as Session | null;
  if (!session || session.expiresAt < Date.now()) {
    if (session) db.run("DELETE FROM sessions WHERE token = ?", [token]);
    return null;
  }
  return session;
}

function requireAuth(req: express.Request, res: express.Response): Session | null {
  const session = getSession(req);
  if (!session) {
    res.status(401).json({ error: "Authentication required" });
    return null;
  }
  return session;
}

function logActivity(params: {
  userId: string;
  method: string;
  success: boolean;
  deviceId?: string;
  credentialId?: string;
  detail?: string;
}) {
  db.run(
    `INSERT INTO login_activity (id, userId, method, success, deviceId, credentialId, detail) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      crypto.randomUUID(),
      params.userId,
      params.method,
      params.success ? 1 : 0,
      params.deviceId || null,
      params.credentialId || null,
      params.detail || null,
    ],
  );
}

function createSession(userId: string, loginMethod: string, deviceId?: string, credentialId?: string): string {
  const token = crypto.randomBytes(32).toString("base64url");
  const expiresAt = Date.now() + 300_000; // 5 min
  db.run(
    `INSERT INTO sessions (token, userId, credentialId, loginMethod, deviceId, expiresAt) VALUES (?, ?, ?, ?, ?, ?)`,
    [token, userId, credentialId || null, loginMethod, deviceId || null, expiresAt],
  );
  return token;
}

// ============================================================
// Password Auth
// ============================================================

// POST /auth/login — email + password
app.post("/auth/login", (req, res) => {
  const { email, password, deviceId } = req.body;
  if (!email || !password) {
    res.status(400).json({ error: "email and password are required" });
    return;
  }

  const user = db.query("SELECT * FROM users WHERE email = ?").get(email) as {
    id: string;
    password: string;
  } | null;

  if (!user) {
    res.status(401).json({ error: "Invalid email or password" });
    return;
  }

  if (user.password !== password) {
    logActivity({ userId: user.id, method: "password", success: false, deviceId, detail: "Wrong password" });
    res.status(401).json({ error: "Invalid email or password" });
    return;
  }

  const token = createSession(user.id, "password", deviceId);
  logActivity({ userId: user.id, method: "password", success: true, deviceId });
  console.log(`[Auth Login] SUCCESS userId=${user.id} loginMethod=password`);
  res.json({ token, loginMethod: "password", expiresIn: 300 });
});

// POST /auth/logout
app.post("/auth/logout", (req, res) => {
  const session = requireAuth(req, res);
  if (!session) return;

  console.log(`[Logout] userId=${session.userId}`);
  db.run("DELETE FROM sessions WHERE token = ?", [session.token]);
  res.json({ success: true, message: "Logged out" });
});

// ============================================================
// Passkey Login
// ============================================================

// POST /passkey/login/options — get challenge + allowCredentials
app.post("/passkey/login/options", (req, res) => {
  const { userId } = req.body;
  if (!userId) {
    res.status(400).json({ error: "userId is required" });
    return;
  }

  const creds = db
    .query("SELECT credentialId, deviceName FROM credentials WHERE userId = ?")
    .all(userId) as { credentialId: string; deviceName: string }[];

  if (creds.length === 0) {
    res.status(404).json({ error: "No passkeys registered for this user" });
    return;
  }

  const challengeId = crypto.randomUUID();
  const challenge = crypto.randomBytes(32).toString("base64url");
  db.run(
    "INSERT INTO challenges (key, challenge, expiresAt) VALUES (?, ?, ?)",
    [challengeId, challenge, Date.now() + 60_000],
  );

  console.log(`[Passkey Login Options] userId=${userId} challengeId=${challengeId.slice(0, 8)}...`);
  res.json({
    challengeId,
    challenge,
    rpId: "localhost",
    allowCredentials: creds,
    timeout: 60000,
  });
});

// POST /passkey/login/verify — verify signature
app.post("/passkey/login/verify", (req, res) => {
  const { challengeId, userId, credentialId, signature, deviceId } = req.body;

  if (!challengeId) {
    res.status(400).json({ error: "challengeId is required" });
    return;
  }

  const cred = db
    .query("SELECT * FROM credentials WHERE credentialId = ? AND userId = ?")
    .get(credentialId, userId) as { publicKey: string; deviceName: string } | null;

  if (!cred) {
    logActivity({ userId, method: "passkey", success: false, deviceId, credentialId, detail: "Unknown credential" });
    res.status(401).json({ error: "Unknown credential" });
    return;
  }

  const stored = db.query("SELECT * FROM challenges WHERE key = ?").get(challengeId) as {
    challenge: string;
    expiresAt: number;
  } | null;

  if (!stored || stored.expiresAt < Date.now()) {
    res.status(400).json({ error: "Challenge expired or not found" });
    return;
  }

  const verifier = crypto.createVerify("SHA256");
  verifier.update(stored.challenge);
  const valid = verifier.verify(cred.publicKey, signature, "base64url");

  db.run("DELETE FROM challenges WHERE key = ?", [challengeId]);

  if (!valid) {
    logActivity({ userId, method: "passkey", success: false, deviceId, credentialId, detail: "Invalid signature" });
    console.log(`[Passkey Login] FAILED userId=${userId} device=${cred.deviceName}`);
    res.status(401).json({ error: "Biometric verification failed" });
    return;
  }

  db.run("UPDATE credentials SET lastUsedAt = datetime('now') WHERE credentialId = ?", [credentialId]);

  const token = createSession(userId, "passkey", deviceId, credentialId);
  logActivity({ userId, method: "passkey", success: true, deviceId, credentialId, detail: `Device: ${cred.deviceName}` });
  console.log(`[Passkey Login] SUCCESS userId=${userId} device=${cred.deviceName}`);
  res.json({
    token,
    loginMethod: "passkey",
    expiresIn: 300,
    device: cred.deviceName,
  });
});

// ============================================================
// Passkey Registration (requires active session)
// ============================================================

// POST /passkey/register/options
app.post("/passkey/register/options", (req, res) => {
  const session = requireAuth(req, res);
  if (!session) return;

  const user = db.query("SELECT email FROM users WHERE id = ?").get(session.userId) as { email: string } | null;

  const challengeId = crypto.randomUUID();
  const challenge = crypto.randomBytes(32).toString("base64url");
  db.run(
    "INSERT INTO challenges (key, challenge, expiresAt) VALUES (?, ?, ?)",
    [challengeId, challenge, Date.now() + 60_000],
  );

  const existing = db
    .query("SELECT credentialId, deviceName FROM credentials WHERE userId = ?")
    .all(session.userId) as { credentialId: string; deviceName: string }[];

  console.log(`[Passkey Register Options] userId=${session.userId} challengeId=${challengeId.slice(0, 8)}...`);
  res.json({
    challengeId,
    challenge,
    rp: { id: "localhost", name: "Everfit" },
    user: { id: session.userId, name: user?.email || session.userId },
    existingCredentials: existing,
  });
});

// POST /passkey/register/verify
app.post("/passkey/register/verify", (req, res) => {
  const session = requireAuth(req, res);
  if (!session) return;

  const { challengeId, publicKey, credentialId, signature, deviceName } = req.body;

  if (!challengeId) {
    res.status(400).json({ error: "challengeId is required" });
    return;
  }

  const stored = db.query("SELECT * FROM challenges WHERE key = ?").get(challengeId) as {
    challenge: string;
    expiresAt: number;
  } | null;

  if (!stored || stored.expiresAt < Date.now()) {
    res.status(400).json({ error: "Challenge expired or not found" });
    return;
  }

  const verifier = crypto.createVerify("SHA256");
  verifier.update(stored.challenge);
  const valid = verifier.verify(publicKey, signature, "base64url");

  db.run("DELETE FROM challenges WHERE key = ?", [challengeId]);

  if (!valid) {
    res.status(401).json({ error: "Invalid signature" });
    return;
  }

  const dup = db.query("SELECT 1 FROM credentials WHERE credentialId = ?").get(credentialId);
  if (dup) {
    res.status(409).json({ error: "Credential already registered" });
    return;
  }

  db.run(
    "INSERT INTO credentials (credentialId, userId, publicKey, deviceName) VALUES (?, ?, ?, ?)",
    [credentialId, session.userId, publicKey, deviceName || "unknown"],
  );

  const total = db
    .query("SELECT COUNT(*) as count FROM credentials WHERE userId = ?")
    .get(session.userId) as { count: number };

  logActivity({
    userId: session.userId,
    method: "passkey-register",
    success: true,
    deviceId: session.deviceId || undefined,
    credentialId,
    detail: `Registered: ${deviceName || "unknown"}`,
  });

  console.log(`[Passkey Register] userId=${session.userId} device=${deviceName || "unknown"}`);
  res.json({
    success: true,
    message: "Passkey registered successfully",
    totalCredentials: total.count,
  });
});

// ============================================================
// Passkey Management (Settings)
// ============================================================

// GET /passkey/list
app.get("/passkey/list", (req, res) => {
  const session = requireAuth(req, res);
  if (!session) return;

  const creds = db
    .query("SELECT credentialId, deviceName, createdAt, lastUsedAt FROM credentials WHERE userId = ?")
    .all(session.userId);

  res.json(creds);
});

// POST /passkey/remove — requires password confirmation, does NOT kill sessions (Rule 6)
app.post("/passkey/remove", (req, res) => {
  const session = requireAuth(req, res);
  if (!session) return;

  const { credentialId, password } = req.body;
  if (!credentialId || !password) {
    res.status(400).json({ error: "credentialId and password are required" });
    return;
  }

  const user = db.query("SELECT password FROM users WHERE id = ?").get(session.userId) as { password: string } | null;
  if (!user || user.password !== password) {
    res.status(403).json({ error: "Password confirmation failed" });
    return;
  }

  const cred = db
    .query("SELECT deviceName FROM credentials WHERE credentialId = ? AND userId = ?")
    .get(credentialId, session.userId) as { deviceName: string } | null;

  if (!cred) {
    res.status(404).json({ error: "Credential not found" });
    return;
  }

  db.run("DELETE FROM credentials WHERE credentialId = ?", [credentialId]);

  const remaining = db
    .query("SELECT COUNT(*) as count FROM credentials WHERE userId = ?")
    .get(session.userId) as { count: number };

  logActivity({
    userId: session.userId,
    method: "passkey-remove",
    success: true,
    credentialId,
    detail: `Removed: ${cred.deviceName}`,
  });

  console.log(`[Passkey Remove] userId=${session.userId} device=${cred.deviceName}`);
  res.json({
    success: true,
    message: `Passkey '${cred.deviceName}' removed. You'll need to use your password to log in next time.`,
    remainingCredentials: remaining.count,
  });
});

// ============================================================
// Passkey Prompt (Post-Login)
// ============================================================

// GET /passkey/should-prompt?deviceId=X&supportsPasskeys=true
app.get("/passkey/should-prompt", (req, res) => {
  const session = requireAuth(req, res);
  if (!session) return;

  const { deviceId, supportsPasskeys } = req.query;

  if (supportsPasskeys !== "true") {
    res.json({ shouldPrompt: false, reason: "device_unsupported" });
    return;
  }

  if (!deviceId) {
    res.json({ shouldPrompt: false, reason: "no_device_id" });
    return;
  }

  const dismissal = db
    .query("SELECT count FROM prompt_dismissals WHERE userId = ? AND deviceId = ?")
    .get(session.userId, deviceId) as { count: number } | null;

  if (dismissal && dismissal.count >= 3) {
    res.json({ shouldPrompt: false, reason: "dismissed_max", dismissCount: dismissal.count });
    return;
  }

  const credCount = db
    .query("SELECT COUNT(*) as count FROM credentials WHERE userId = ?")
    .get(session.userId) as { count: number };

  if (credCount.count === 0) {
    res.json({ shouldPrompt: true, reason: "no_passkeys", dismissCount: dismissal?.count || 0 });
    return;
  }

  res.json({ shouldPrompt: true, reason: "no_passkey_on_device", dismissCount: dismissal?.count || 0 });
});

// POST /passkey/dismiss-prompt
app.post("/passkey/dismiss-prompt", (req, res) => {
  const session = requireAuth(req, res);
  if (!session) return;

  const { deviceId } = req.body;
  if (!deviceId) {
    res.status(400).json({ error: "deviceId is required" });
    return;
  }

  db.run(
    `INSERT INTO prompt_dismissals (userId, deviceId, count, lastDismissedAt)
     VALUES (?, ?, 1, datetime('now'))
     ON CONFLICT(userId, deviceId) DO UPDATE SET count = count + 1, lastDismissedAt = datetime('now')`,
    [session.userId, deviceId],
  );

  const updated = db
    .query("SELECT count FROM prompt_dismissals WHERE userId = ? AND deviceId = ?")
    .get(session.userId, deviceId) as { count: number };

  console.log(`[Prompt Dismiss] userId=${session.userId} deviceId=${deviceId} count=${updated.count}`);
  res.json({ success: true, dismissCount: updated.count, maxDismissals: 3 });
});

// ============================================================
// Profile & Activity
// ============================================================

// GET /me/profile
app.get("/me/profile", (req, res) => {
  const session = requireAuth(req, res);
  if (!session) return;

  const user = db.query("SELECT id, email, createdAt FROM users WHERE id = ?").get(session.userId) as {
    id: string;
    email: string;
    createdAt: string;
  } | null;

  const creds = db
    .query("SELECT credentialId, deviceName, createdAt, lastUsedAt FROM credentials WHERE userId = ?")
    .all(session.userId);

  res.json({
    user: { id: user?.id, email: user?.email, createdAt: user?.createdAt },
    session: {
      loginMethod: session.loginMethod,
      authenticatedWith: session.credentialId,
      deviceId: session.deviceId,
    },
    passkeys: creds,
  });
});

// GET /me/activity
app.get("/me/activity", (req, res) => {
  const session = requireAuth(req, res);
  if (!session) return;

  const activity = db
    .query("SELECT * FROM login_activity WHERE userId = ? ORDER BY createdAt DESC LIMIT 20")
    .all(session.userId);

  res.json(activity);
});

// ============================================================
// Debug / Test Helpers
// ============================================================

app.get("/db", (_req, res) => {
  res.json({
    users: db.query("SELECT id, email, createdAt FROM users").all(),
    credentials: db.query("SELECT * FROM credentials").all(),
    challenges: db.query("SELECT * FROM challenges").all(),
    sessions: db.query("SELECT token, userId, loginMethod, deviceId, expiresAt, createdAt FROM sessions").all(),
    prompt_dismissals: db.query("SELECT * FROM prompt_dismissals").all(),
    login_activity: db.query("SELECT * FROM login_activity ORDER BY createdAt DESC").all(),
  });
});

app.get("/db/:table", (req, res) => {
  const allowed = ["users", "credentials", "challenges", "sessions", "prompt_dismissals", "login_activity"];
  const table = req.params.table;
  if (!allowed.includes(table)) {
    res.status(400).json({ error: `Invalid table. Allowed: ${allowed.join(", ")}` });
    return;
  }
  res.json(db.query(`SELECT * FROM ${table}`).all());
});

app.post("/test/keygen", (req, res) => {
  const { deviceName } = req.body || {};
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  res.json({
    publicKey: publicKey.export({ type: "spki", format: "pem" }),
    privateKey: privateKey.export({ type: "sec1", format: "pem" }),
    credentialId: crypto.randomUUID(),
    deviceName: deviceName || "unknown",
  });
});

app.post("/test/sign", (req, res) => {
  const { privateKey: pem, data } = req.body;
  try {
    const key = crypto.createPrivateKey(pem);
    const signer = crypto.createSign("SHA256");
    signer.update(data);
    res.json({ signature: signer.sign(key, "base64url") });
  } catch {
    res.status(400).json({ error: "Invalid key or data" });
  }
});

// ============================================================
// Start
// ============================================================
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`\nEverfit Passkey Login Server — http://localhost:${PORT}`);
  console.log(`Database: biometric.db | Seed user: demo@everfit.io / password123\n`);
  console.log("Password Auth:");
  console.log("  POST /auth/login              - Email + password");
  console.log("  POST /auth/logout             - Invalidate session");
  console.log("\nPasskey Login:");
  console.log("  POST /passkey/login/options    - Get challenge + allowCredentials");
  console.log("  POST /passkey/login/verify     - Verify passkey signature");
  console.log("\nPasskey Registration (auth required):");
  console.log("  POST /passkey/register/options - Get registration challenge");
  console.log("  POST /passkey/register/verify  - Complete registration");
  console.log("\nPasskey Management:");
  console.log("  GET  /passkey/list             - List all passkeys");
  console.log("  POST /passkey/remove           - Remove passkey (password required)");
  console.log("  GET  /passkey/should-prompt     - Check if should show passkey prompt");
  console.log("  POST /passkey/dismiss-prompt    - Dismiss prompt");
  console.log("\nProfile & Activity:");
  console.log("  GET  /me/profile               - User profile + session info");
  console.log("  GET  /me/activity              - Login activity log");
  console.log("\nDebug:");
  console.log("  GET  /db                       - All tables");
  console.log("  GET  /db/:table                - Specific table");
  console.log("  POST /test/keygen              - Generate EC keypair");
  console.log("  POST /test/sign                - Sign data");
});
