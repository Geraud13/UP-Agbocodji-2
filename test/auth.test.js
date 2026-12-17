import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { hashPassword, verifyPassword } from "../lib/auth.js";
import loginHandler from "../api/auth/login.js";
import changePasswordHandler from "../api/auth/change-password.js";

function invoke(handler, body) {
  const response = {
    headers: {},
    setHeader(name, value) { this.headers[name] = value; },
    end(value) { this.body = JSON.parse(value); }
  };
  return handler({method: "POST", body}, response).then(() => response);
}

test("scrypt hashes verify only the matching password", async () => {
  const hash = await hashPassword("motdepasse123");
  assert.match(hash, /^scrypt\$/);
  assert.equal(await verifyPassword("rup", "motdepasse123", hash), true);
  assert.equal(await verifyPassword("rup", "autremotdepasse123", hash), false);
});

test("existing account hashes remain verifiable during migration", async () => {
  const legacyHash = createHash("sha256")
    .update("up-agbocodji2|rup:motdepasse123", "utf8")
    .digest("hex");
  assert.equal(await verifyPassword("rup", "motdepasse123", legacyHash), true);
  assert.equal(await verifyPassword("rup", "incorrect", legacyHash), false);
});

test("auth endpoints report missing database configuration instead of succeeding", async () => {
  const previousUrl = process.env.DATABASE_URL;
  process.env.DATABASE_URL = "";
  try {
    const login = await invoke(loginHandler, {accountId: "rup", password: "example"});
    const change = await invoke(changePasswordHandler, {
      accountId: "rup",
      currentPassword: "example",
      newPassword: "newpass123"
    });
    assert.equal(login.statusCode, 503);
    assert.match(login.body.error, /base de données n'est pas configurée/);
    assert.equal(change.statusCode, 503);
    assert.match(change.body.error, /base de données n'est pas configurée/);
  } finally {
    if (previousUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = previousUrl;
  }
});
