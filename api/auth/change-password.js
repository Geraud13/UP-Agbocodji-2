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
    const { accountId, currentPassword, newPassword } = await readJson(req);
    if (
      typeof accountId !== "string" ||
      !Object.hasOwn(DEFAULT_HASHES, accountId) ||
      typeof currentPassword !== "string" ||
      currentPassword.length === 0 ||
      currentPassword.length > 1024 ||
      typeof newPassword !== "string" ||
      newPassword.length > 1024
    ) {
      return sendJson(res, 400, { error: "Données invalides." });
    }
    if (newPassword.length < 8 || !/\d/.test(newPassword)) {
      return sendJson(res, 400, { error: "Le nouveau mot de passe doit avoir au moins 8 caractères et un chiffre." });
    }

    const sql = getDatabase();
    await ensureAccounts(sql);
    const rows = await sql`
      SELECT password_hash FROM up_accounts WHERE id = ${accountId} LIMIT 1
    `;
    const storedHash = rows[0]?.password_hash;
    if (!storedHash || !(await verifyPassword(accountId, currentPassword, storedHash))) {
      return sendJson(res, 401, { error: "Le mot de passe actuel est incorrect." });
    }
    if (await verifyPassword(accountId, newPassword, storedHash)) {
      return sendJson(res, 400, { error: "Choisissez un mot de passe différent de l'actuel." });
    }

    const updatedHash = await hashPassword(newPassword);
    const updated = await sql`
      UPDATE up_accounts
      SET password_hash = ${updatedHash}, updated_at = NOW()
      WHERE id = ${accountId} AND password_hash = ${storedHash}
      RETURNING id
    `;
    if (!updated.length) {
      return sendJson(res, 409, { error: "Le mot de passe a changé entre-temps. Reconnectez-vous et réessayez." });
    }

    return sendJson(res, 200, { ok: true });
  } catch (error) {
    if (error instanceof SyntaxError) {
      return sendJson(res, 400, { error: "Requête invalide." });
    }
    return sendServerError(res, error);
  }
}
