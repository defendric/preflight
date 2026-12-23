import jwt from "jsonwebtoken";
export function verify(token: string) {
  return jwt.verify(token, secret, { algorithms: ["none"] });
}
export function readClaims(token: string) {
  return jwt.decode(token);
}
