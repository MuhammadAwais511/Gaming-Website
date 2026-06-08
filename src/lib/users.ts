import crypto from "crypto";

export interface UserRecord {
  id: string;
  name: string;
  email: string;
  passwordHash: string;
  salt: string;
  createdAt: string;
}

/**
 * ⚠️ Vercel-safe temporary storage
 * NOTE: resets on redeploy / cold start
 */
let users: UserRecord[] = [];

function hashPassword(password: string, salt: string) {
  return crypto
    .pbkdf2Sync(password, salt, 310000, 32, "sha256")
    .toString("hex");
}

export async function getUserByEmail(email: string) {
  return (
    users.find((u) => u.email === email.toLowerCase()) || null
  );
}

export async function createUser({
  name,
  email,
  password,
}: {
  name: string;
  email: string;
  password: string;
}) {
  const existing = await getUserByEmail(email);
  if (existing) return existing;

  const salt = crypto.randomBytes(16).toString("hex");

  const user: UserRecord = {
    id: crypto.randomUUID(),
    name,
    email: email.toLowerCase(),
    salt,
    passwordHash: hashPassword(password, salt),
    createdAt: new Date().toISOString(),
  };

  users.push(user);

  return user;
}

export async function validateUser(email: string, password: string) {
  const user = await getUserByEmail(email);
  if (!user) return null;

  const hash = hashPassword(password, user.salt);

  return hash === user.passwordHash ? user : null;
}
