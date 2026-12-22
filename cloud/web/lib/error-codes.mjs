/** Specific, server-owned error codes must reach the client as themselves.
 *
 * Historically every unexpected exception in the decode gateways collapsed
 * into SERVICE_UNAVAILABLE, so Android (and the operator) could not tell an
 * invalid worker result from a dead Redis. This module is the single
 * allow-list: only codes named here (carried on error.code or as the exact
 * Error message thrown by our own code) pass through, each with its HTTP
 * status. Anything else — arbitrary exception text, upstream messages,
 * paths — still becomes SERVICE_UNAVAILABLE/503 and is never leaked.
 */
export const SPECIFIC_ERRORS=Object.freeze({
  // Worker contract violations: the worker answered, but its result did
  // not validate. Distinct from "service down" so clients stop retrying
  // the same input and support sees the real cause.
  INVALID_WORKER_RESULT:502,
  INVALID_WORKER_JSON:502,
  INVALID_WORKER_SHAPE:502,
  INVALID_CAPABILITIES:502,
  // Worker availability / capacity.
  ENGINE_UNAVAILABLE:503,
  ENGINE_TIMEOUT:504,
  WORKER_UNAVAILABLE:503,
  WORKER_NOT_CONFIGURED:503,
  WORKER_NOT_READY:503,
  UNSAFE_WORKER_ORIGIN:503,
  ATTESTATION_NOT_CONFIGURED:503,
  // Size limits.
  INPUT_TOO_LARGE:413,
  OUTPUT_TOO_LARGE:413,
  OUTPUT_OVER_LIMIT:413,
  // Caller/input problems already named by the gateways.
  INVALID_REQUEST:400,
  INVALID_BASE64:400,
  INVALID_CREDENTIALS:400,
  INVALID_REFERENCE:400,
  USER_CONSENT_REQUIRED:400,
  UNSUPPORTED_FORMAT:422,
  UNSUPPORTED_VERSION:422,
  UNSUPPORTED_METHOD:422,
  UNSUPPORTED_VARIANT:422,
  INVALID_INPUT:422,
  PASSWORD_REQUIRED:422,
  HWID_REQUIRED:422,
  HWID_PASSWORD_REQUIRED:422,
  AUTH_FAILED:422,
  DECODE_FAILED:422,
  REMOTE_DECODER_FAILED:502,
  REMOTE_NOT_CONFIGURED:503,
  REMOTE_NETWORK_DENIED:502,
  REMOTE_PROVIDER_UNAVAILABLE:502,
  REMOTE_CONFIG_UNAVAILABLE:410,
  REMOTE_RESPONSE_INVALID:502,
  REMOTE_INTEGRITY_FAILED:502,
  REMOTE_TOO_LARGE:413,
  SERVICE_MAINTENANCE:503,
  RATE_LIMITED:429,
  AD_REQUIRED:429,
  // Catalog / policy state.
  PROVIDER_STATE_INVALID:503,
  PROVIDER_BUSY:503,
  CATALOG_VERSION_INVALID:503,
  CATALOG_VERSION_ROLLBACK:503,
  CATALOG_VERSION_EXHAUSTED:503,
  INVALID_CATALOG_VERSION:503,
  EXPORT_POLICY_INVALID:503,
  EXPORT_POLICY_UNAVAILABLE:503,
  V2_POLICY_INVALID:503,
  V2_POLICY_UNAVAILABLE:503,
  V2_PLAY_POLICY_INVALID:503,
  V2_PLAY_POLICY_UNAVAILABLE:503,
  V2_DEVICE_POLICY_INVALID:503,
  V2_DEVICE_POLICY_UNAVAILABLE:503,
});

/** Canonical client code for an internal alias (wire name may differ). */
const CANONICAL=Object.freeze({
  OUTPUT_OVER_LIMIT:"OUTPUT_TOO_LARGE",
  UNSAFE_WORKER_ORIGIN:"ENGINE_UNAVAILABLE",
  WORKER_UNAVAILABLE:"ENGINE_UNAVAILABLE",
  WORKER_NOT_READY:"ENGINE_UNAVAILABLE",
  WORKER_NOT_CONFIGURED:"ENGINE_UNAVAILABLE",
});

const isTimeout=error=>error?.name==="TimeoutError"||error?.name==="AbortError"||
  error?.code==="ETIMEDOUT"||error?.cause?.code==="ETIMEDOUT";

/**
 * Map any thrown value to {code,status}. Recognized specific codes are
 * preserved; timeouts become ENGINE_TIMEOUT; everything else is the
 * generic SERVICE_UNAVAILABLE. Never returns caller/upstream text.
 */
export function specificError(error){
  if(isTimeout(error))return {code:"ENGINE_TIMEOUT",status:504};
  for(const candidate of [error?.code,error?.message]){
    if(typeof candidate==="string"&&Object.hasOwn(SPECIFIC_ERRORS,candidate))
      return {code:CANONICAL[candidate]||candidate,status:SPECIFIC_ERRORS[candidate]};
  }
  return {code:"SERVICE_UNAVAILABLE",status:503};
}

/** True when a worker-returned error code may be relayed verbatim. */
export const isSpecificCode=code=>typeof code==="string"&&
  Object.hasOwn(SPECIFIC_ERRORS,code);
