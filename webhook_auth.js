/**
 * Zero-dependency HMAC-SHA256 webhook signer and verifier with replay protection.
 * Requires Node.js 18+ (uses built-in node:crypto).
 */
import crypto from "node:crypto";

export function signWebhook(payload, secret, timestamp = Math.floor(Date.now() / 1000)) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), "utf8");
  const prefix = Buffer.from(`${timestamp}.`, "utf8");
  const digest = crypto
    .createHmac("sha256", secret)
    .update(Buffer.concat([prefix, body]))
    .digest("hex");
  return `t=${timestamp},v1=${digest}`;
}

export function parseSignatureHeader(header) {
  let timestamp = null;
  const signatures = [];
  for (const part of String(header || "").split(",")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key === "t" && /^\d+$/.test(val)) timestamp = Number(val);
    if (key === "v1" && val) signatures.push(val);
  }
  if (timestamp === null || signatures.length === 0) {
    throw new Error("Invalid webhook signature header format.");
  }
  return { timestamp, signatures };
}

function safeEqualHex(expected, actual) {
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(actual, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function verifyWebhook(payload, header, secret, toleranceSeconds = 300, now = Math.floor(Date.now() / 1000)) {
  let parsed;
  try {
    parsed = parseSignatureHeader(header);
  } catch {
    return false;
  }
  if (toleranceSeconds >= 0 && Math.abs(now - parsed.timestamp) > toleranceSeconds) {
    return false;
  }
  const expectedHeader = signWebhook(payload, secret, parsed.timestamp);
  const expectedSig = expectedHeader.split("v1=")[1];
  return parsed.signatures.some((sig) => safeEqualHex(expectedSig, sig));
}

// Built-in self-test when executed directly (`node webhook_auth.js`)
if (import.meta.url === `file://${process.argv[1]}`) {
  const body = '{"event":"invoice.paid","id":"evt_123"}';
  const secret = "whsec_demo_secret";
  const now = 1735390000;
  const sig = signWebhook(body, secret, now);
  if (!verifyWebhook(body, sig, secret, 300, now + 30)) throw new Error("Valid sig failed");
  if (verifyWebhook(body + " ", sig, secret, 300, now)) throw new Error("Tampered body passed");
  if (verifyWebhook(body, sig, "wrong", 300, now)) throw new Error("Wrong secret passed");
  if (verifyWebhook(body, sig, secret, 300, now + 999)) throw new Error("Expired sig passed");
  console.log("OK: Node.js webhook signature self-tests passed.");
}
