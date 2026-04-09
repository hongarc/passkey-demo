/**
 * Everfit Passkey Login — PRD Simulator (no 2FA)
 *
 * Run: bun run server.ts  (terminal 1)
 *      bun run client.ts  (terminal 2)
 */
import crypto from "node:crypto";

const BASE = "http://localhost:3000";
const EMAIL = "demo@everfit.io";
const PASSWORD = "password123";
const USER_ID = "user-demo-001";

// ============================================================
// Helpers
// ============================================================
async function api(
  path: string,
  opts: { body?: object; method?: string; token?: string; expectFail?: boolean } = {},
) {
  const { body, method = "POST", token, expectFail } = opts;
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = `Bearer ${token}`;

  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json();
  if (!res.ok && !expectFail) {
    throw new Error(`${method} ${path} failed (${res.status}): ${JSON.stringify(data)}`);
  }
  return { status: res.status, ok: res.ok, data };
}

function generateDevice(name: string) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  return {
    name,
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }) as string,
    privateKey,
    credentialId: crypto.randomUUID(),
  };
}

function sign(privateKey: crypto.KeyObject, data: string): string {
  const signer = crypto.createSign("SHA256");
  signer.update(data);
  return signer.sign(privateKey, "base64url");
}

async function registerPasskey(device: ReturnType<typeof generateDevice>, token: string) {
  const opts = await api("/passkey/register/options", { token });
  const signature = sign(device.privateKey, opts.data.challenge);
  return api("/passkey/register/verify", {
    token,
    body: {
      challengeId: opts.data.challengeId,
      publicKey: device.publicKeyPem,
      credentialId: device.credentialId,
      signature,
      deviceName: device.name,
    },
  });
}

async function passkeyLogin(device: ReturnType<typeof generateDevice>, deviceId: string, expectFail = false) {
  const opts = await api("/passkey/login/options", { body: { userId: USER_ID } });
  const signature = sign(device.privateKey, opts.data.challenge);
  return api("/passkey/login/verify", {
    body: { challengeId: opts.data.challengeId, userId: USER_ID, credentialId: device.credentialId, signature, deviceId },
    expectFail,
  });
}

// ============================================================
// Simulator
// ============================================================
async function main() {
  console.log("╔══════════════════════════════════════════════╗");
  console.log("║  Everfit Passkey Login — PRD Simulator       ║");
  console.log("╚══════════════════════════════════════════════╝\n");

  const deviceA = generateDevice("iPhone 15 — iCloud Keychain");
  const deviceB = generateDevice("MacBook Pro — Chrome");

  let tokenA = "";
  let tokenB = "";
  let passkeyTokenA = "";

  // ===========================================================
  console.log("── Phase 1: Password Login ──\n");
  // ===========================================================

  // Step 1
  console.log("Step 1: Password login...");
  const login1 = await api("/auth/login", {
    body: { email: EMAIL, password: PASSWORD, deviceId: "device-a" },
  });
  tokenA = login1.data.token;
  console.log(`  loginMethod: ${login1.data.loginMethod}\n`);

  // Step 2: Wrong password
  console.log("Step 2: Wrong password (should fail)...");
  const login2 = await api("/auth/login", {
    body: { email: EMAIL, password: "wrong", deviceId: "device-a" },
    expectFail: true,
  });
  console.log(`  status: ${login2.status} — ${login2.data.error}\n`);

  // ===========================================================
  console.log("── Phase 2: Passkey Registration (Post-Login Prompt) ──\n");
  // ===========================================================

  // Step 3
  console.log("Step 3: Check passkey prompt...");
  const prompt1 = await api("/passkey/should-prompt?deviceId=device-a&supportsPasskeys=true", {
    method: "GET", token: tokenA,
  });
  console.log(`  shouldPrompt: ${prompt1.data.shouldPrompt} (${prompt1.data.reason})\n`);

  // Step 4
  console.log("Step 4: Register passkey (iPhone 15)...");
  console.log("  [BIOMETRIC] Face ID scanning... OK");
  const reg1 = await registerPasskey(deviceA, tokenA);
  console.log(`  ${reg1.data.message} (total: ${reg1.data.totalCredentials})\n`);

  // Step 5
  console.log("Step 5: Check prompt again...");
  const prompt2 = await api("/passkey/should-prompt?deviceId=device-a&supportsPasskeys=true", {
    method: "GET", token: tokenA,
  });
  console.log(`  shouldPrompt: ${prompt2.data.shouldPrompt} (${prompt2.data.reason})\n`);

  // ===========================================================
  console.log("── Phase 3: Passkey Login ──\n");
  // ===========================================================

  // Step 6
  console.log("Step 6: Passkey login from Device A...");
  console.log("  [BIOMETRIC] Face ID scanning... OK");
  const pk1 = await passkeyLogin(deviceA, "device-a");
  passkeyTokenA = pk1.data.token;
  console.log(`  loginMethod: ${pk1.data.loginMethod}`);
  console.log(`  device: ${pk1.data.device}\n`);

  // Step 7
  console.log("Step 7: Verify profile...");
  const profile1 = await api("/me/profile", { method: "GET", token: passkeyTokenA });
  console.log(`  loginMethod: ${profile1.data.session.loginMethod}`);
  console.log(`  email: ${profile1.data.user.email}\n`);

  // ===========================================================
  console.log("── Phase 4: Multi-Device ──\n");
  // ===========================================================

  // Step 8
  console.log("Step 8: Password login from Device B...");
  const login3 = await api("/auth/login", {
    body: { email: EMAIL, password: PASSWORD, deviceId: "device-b" },
  });
  tokenB = login3.data.token;
  console.log(`  loginMethod: ${login3.data.loginMethod}\n`);

  // Step 9
  console.log("Step 9: Register passkey (MacBook Pro)...");
  console.log("  [BIOMETRIC] Touch ID scanning... OK");
  const reg2 = await registerPasskey(deviceB, tokenB);
  console.log(`  ${reg2.data.message} (total: ${reg2.data.totalCredentials})\n`);

  // Step 10
  console.log("Step 10: Passkey login from Device B...");
  console.log("  [BIOMETRIC] Touch ID scanning... OK");
  const pk2 = await passkeyLogin(deviceB, "device-b");
  tokenB = pk2.data.token;
  console.log(`  loginMethod: ${pk2.data.loginMethod} device: ${pk2.data.device}\n`);

  // ===========================================================
  console.log("── Phase 5: Passkey Management ──\n");
  // ===========================================================

  // Step 11
  console.log("Step 11: List all passkeys...");
  const list = await api("/passkey/list", { method: "GET", token: tokenB });
  for (const pk of list.data) {
    console.log(`  - ${pk.deviceName} (lastUsed: ${pk.lastUsedAt || "never"})`);
  }
  console.log();

  // Step 12
  console.log("Step 12: Remove iPhone passkey (password confirmation)...");
  const del = await api("/passkey/remove", {
    token: tokenB,
    body: { credentialId: deviceA.credentialId, password: PASSWORD },
  });
  console.log(`  ${del.data.message}`);
  console.log(`  remaining: ${del.data.remainingCredentials}\n`);

  // Step 13: Rule 6 — old session still works
  console.log("Step 13: Old passkey session still works after revocation (Rule 6)...");
  const profile2 = await api("/me/profile", { method: "GET", token: passkeyTokenA });
  console.log(`  profile access: ${profile2.ok ? "SUCCESS" : "FAILED"}`);
  console.log(`  (Session NOT invalidated — passkey revocation ≠ session kill)\n`);

  // Step 14
  console.log("Step 14: Passkey login from Device A fails (revoked)...");
  const pk3 = await passkeyLogin(deviceA, "device-a", true);
  console.log(`  status: ${pk3.status} — ${pk3.data.error}\n`);

  // Step 15: MacBook still works
  console.log("Step 15: Passkey login from Device B still works...");
  const pk4 = await passkeyLogin(deviceB, "device-b");
  tokenB = pk4.data.token;
  console.log(`  loginMethod: ${pk4.data.loginMethod} device: ${pk4.data.device}\n`);

  // ===========================================================
  console.log("── Phase 6: Prompt Dismissal ──\n");
  // ===========================================================

  // Step 16
  console.log("Step 16: Check prompt on Device C...");
  const prompt3 = await api("/passkey/should-prompt?deviceId=device-c&supportsPasskeys=true", {
    method: "GET", token: tokenB,
  });
  console.log(`  shouldPrompt: ${prompt3.data.shouldPrompt}\n`);

  // Step 17
  console.log("Step 17: Dismiss prompt 3 times...");
  for (let i = 1; i <= 3; i++) {
    const d = await api("/passkey/dismiss-prompt", {
      token: tokenB,
      body: { deviceId: "device-c" },
    });
    console.log(`  Dismiss ${i}: count=${d.data.dismissCount}/${d.data.maxDismissals}`);
  }
  console.log();

  // Step 18
  console.log("Step 18: Prompt no longer shows...");
  const prompt4 = await api("/passkey/should-prompt?deviceId=device-c&supportsPasskeys=true", {
    method: "GET", token: tokenB,
  });
  console.log(`  shouldPrompt: ${prompt4.data.shouldPrompt} (${prompt4.data.reason})\n`);

  // ===========================================================
  console.log("── Phase 7: Final State ──\n");
  // ===========================================================

  // Step 19
  console.log("Step 19: Login activity log...");
  const activity = await api("/me/activity", { method: "GET", token: tokenB });
  for (const a of activity.data.slice(0, 10)) {
    const icon = a.success ? "✓" : "✗";
    console.log(`  ${icon} ${a.method.padEnd(18)} ${a.detail || ""}`);
  }
  console.log(`  ... (${activity.data.length} total entries)\n`);

  // Step 20
  console.log("Step 20: Database summary...");
  const dbData = await api("/db", { method: "GET" });
  console.log(`  users:              ${dbData.data.users.length}`);
  console.log(`  credentials:        ${dbData.data.credentials.length}`);
  console.log(`  sessions:           ${dbData.data.sessions.length}`);
  console.log(`  prompt_dismissals:  ${dbData.data.prompt_dismissals.length}`);
  console.log(`  login_activity:     ${dbData.data.login_activity.length}`);
  console.log();

  console.log("╔══════════════════════════════════════════════╗");
  console.log("║         All 20 steps completed!              ║");
  console.log("╚══════════════════════════════════════════════╝");
}

main().catch(console.error);
