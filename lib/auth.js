import { createHash, randomBytes, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import { neon } from "@neondatabase/serverless";

const scrypt = promisify(scryptCallback);

const DEFAULT_ACCOUNTS = [
  { id: "rup", h: "67c36b613c199e3beae84d21fc9e0a9fb072421b7776855fbce0b392a1595a5f" },
  { id: "corup", h: "79114ec8d8dd0c53a46b3c3efba3f3f12a365d80b9f6d289cf3e1a1f345158dd" },
  { id: "secretaire", h: "9daa24b73216cb8d482b91943e24d58d46d9d77192fc8a70854fa75902f79354" },
  { id: "ecole1", h: "d7db5f5daba8610b1b27befe27492083da74872ec0c3fb0151e12c9c75054fb9" },
  { id: "ecole2", h: "e981f5e937ed6f045fd69dc3bc9c98e26a1f4d557b8070cfd9daeb0421303968" },
  { id: "ecole3", h: "8116fdd8b68275dedbc1fccb75e543a80837681806310c484b6a1d9fa35736b9" },
  { id: "ecole4", h: "280a6e575736b8fb3e752add45dc3240c412129916f38bd2fbc9e0bb5d05cddd" }
];
export const DEFAULT_HASHES = Object.fromEntries(DEFAULT_ACCOUNTS.map(({ id, h }) => [id, h]));

export class DatabaseConfigurationError extends Error {}

export function getDatabase() {
  if (!process.env.DATABASE_URL) {
    throw new DatabaseConfigurationError("La base de données n'est pas configurée sur le serveur.");
  }
  return neon(process.env.DATABASE_URL);
}

export async function ensureAccounts(sql) {
  await sql`
    CREATE TABLE IF NOT EXISTS up_accounts (
      id TEXT PRIMARY KEY,
      password_hash TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `;

  for (const { id, h } of DEFAULT_ACCOUNTS) {
    await sql`
      INSERT INTO up_accounts (id, password_hash)
      VALUES (${id}, ${h})
      ON CONFLICT (id) DO NOTHING
    `;
  }
}

function equalBuffers(left, right) {
  return left.length === right.length && timingSafeEqual(left, right);
}

function legacyHash(id, password) {
  return createHash("sha256")
    .update(`up-agbocodji2|${id}:${password}`, "utf8")
    .digest("hex");
}

export async function verifyPassword(id, password, storedHash) {
  if (storedHash.startsWith("scrypt$")) {
    const [, saltText, keyText] = storedHash.split("$");
    if (!saltText || !keyText) return false;
    const salt = Buffer.from(saltText, "base64");
    const expected = Buffer.from(keyText, "base64");
    const actual = await scrypt(password, salt, expected.length);
    return equalBuffers(actual, expected);
  }

  const actual = Buffer.from(legacyHash(id, password), "hex");
  const expected = Buffer.from(storedHash, "hex");
  return equalBuffers(actual, expected);
}

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await scrypt(password, salt, 64);
  return `scrypt$${salt.toString("base64")}$${key.toString("base64")}`;
}

export async function readJson(req) {
  if (req.body && typeof req.body === "object") return req.body;
  const raw = typeof req.body === "string"
    ? req.body
    : await new Promise((resolve, reject) => {
        let body = "";
        req.setEncoding("utf8");
        req.on("data", chunk => { body += chunk; });
        req.on("end", () => resolve(body));
        req.on("error", reject);
      });
  return JSON.parse(raw);
}

export function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(payload));
}

export function sendServerError(res, error) {
  if (error instanceof DatabaseConfigurationError) {
    return sendJson(res, 503, { error: error.message });
  }
  console.error("Authentication database request failed:", error?.name || "UnknownError");
  return sendJson(res, 503, { error: "Service momentanément indisponible. Réessayez plus tard." });
}
