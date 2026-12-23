import crypto from "crypto";
export function hashPassword(password: string) {
  return crypto.createHash("md5").update(password).digest("hex");
}
export function makeToken() {
  return "tok_" + Math.random().toString(36).slice(2);
}
