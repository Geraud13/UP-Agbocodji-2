import {
  DEFAULT_HASHES,
  ensureAccounts,
  getDatabase,
  hashPassword,
  readJson,
  sendJson,
  sendServerError,
  verifyPassword
} from "../../lib/auth.js";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return sendJson(res, 405, { error: "Méthode non autorisée." });
  }

  try {
    const { accountId, password } = await readJson(req);
    if (
      typeof accountId !== "string" ||
      typeof password !== "string" ||
      password.length === 0 ||
      password.length > 1024 ||
      !Object.hasOwn(DEFAULT_HASHES, accountId)
    ) {
      return sendJson(res, 400, { error: "Identifiant ou mot de passe invalide." });
    }

    const sql = getDatabase();
    await ensureAccounts(sql);
    const rows = await sql`
      SELECT password_hash FROM up_accounts WHERE id = ${accountId} LIMIT 1
    `;
    const storedHash = rows[0]?.password_hash;
    if (!storedHash || !(await verifyPassword(accountId, password, storedHash))) {
      return sendJson(res, 401, { error: "NOM ou mot de passe incorrect." });
    }

    const needsPasswordChange = storedHash === DEFAULT_HASHES[accountId];
    if (!storedHash.startsWith("scrypt$")) {
      const upgradedHash = await hashPassword(password);
      await sql`
        UPDATE up_accounts
        SET password_hash = ${upgradedHash}, updated_at = NOW()
        WHERE id = ${accountId} AND password_hash = ${storedHash}
      `;
    }

    return sendJson(res, 200, { accountId, needsPasswordChange });
  } catch (error) {
    if (error instanceof SyntaxError) {
      return sendJson(res, 400, { error: "Requête invalide." });
    }
    return sendServerError(res, error);
  }
}
