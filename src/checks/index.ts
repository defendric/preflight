import type { Check } from "../types.js";
import { envFilesCheck } from "./envFiles.js";
import { secretsCheck } from "./secrets.js";
import { supabaseCheck } from "./supabase.js";
import { debugConfigCheck } from "./debugConfig.js";
import { corsCheck } from "./cors.js";
import { jwtAuthCheck } from "./jwtAuth.js";
import { dangerousSinksCheck } from "./dangerousSinks.js";
import { apiAuthCheck } from "./apiAuth.js";
import { weakCryptoCheck } from "./weakCrypto.js";
import { securityHeadersCheck } from "./securityHeaders.js";

/** All checks, in roughly descending order of typical impact. */
export const CHECKS: Check[] = [
  envFilesCheck,
  secretsCheck,
  supabaseCheck,
  apiAuthCheck,
  jwtAuthCheck,
  dangerousSinksCheck,
  debugConfigCheck,
  corsCheck,
  weakCryptoCheck,
  securityHeadersCheck,
];
