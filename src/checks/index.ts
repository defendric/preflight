import type { Check } from "../types.js";
import { envFilesCheck } from "./envFiles.js";
import { secretsCheck } from "./secrets.js";
import { moreSecretsCheck, dangerousFilesCheck } from "./moreSecrets.js";
import { supabaseCheck } from "./supabase.js";
import { apiAuthCheck } from "./apiAuth.js";
import { jwtAuthCheck } from "./jwtAuth.js";
import { dangerousSinksCheck } from "./dangerousSinks.js";
import { injectionExtraCheck } from "./injectionExtra.js";
import { debugConfigCheck } from "./debugConfig.js";
import { pythonSettingsCheck } from "./pythonSettings.js";
import { corsCheck } from "./cors.js";
import { cookiesCheck } from "./cookies.js";
import { clientSideCheck } from "./clientSide.js";
import { weakCryptoCheck } from "./weakCrypto.js";
import { securityHeadersCheck } from "./securityHeaders.js";
import { dependenciesCheck } from "./dependencies.js";
import { dockerCheck } from "./docker.js";
import { cicdCheck } from "./cicd.js";
import { defaultCredsCheck } from "./defaultCreds.js";
import { uploadsAndRateCheck } from "./uploadsAndRate.js";

/** All static checks, in roughly descending order of typical impact. */
export const CHECKS: Check[] = [
  envFilesCheck,
  secretsCheck,
  moreSecretsCheck,
  dangerousFilesCheck,
  supabaseCheck,
  apiAuthCheck,
  defaultCredsCheck,
  jwtAuthCheck,
  dangerousSinksCheck,
  injectionExtraCheck,
  pythonSettingsCheck,
  debugConfigCheck,
  corsCheck,
  cookiesCheck,
  clientSideCheck,
  weakCryptoCheck,
  uploadsAndRateCheck,
  dependenciesCheck,
  dockerCheck,
  cicdCheck,
  securityHeadersCheck,
];
