import { createHash } from "node:crypto";
import { settings, limits } from "./c3-config.mjs";
let promise;
export async function store() {
  if (!/^rediss?:\/\//.test(settings().redisUrl||"")) throw Error("C3_NOT_CONFIGURED");
  if (!promise) {
    promise = import("redis").then(async ({ createClient }) => {
      const client = createClient({ url: settings().redisUrl, socket: { connectTimeout: 3000, reconnectStrategy: false } });
      client.on("error", () => {}); // Do not log Redis URLs or private sessions.
      await client.connect();
      return client;
    }).catch(error => { promise = undefined; throw error; });
  }
  return promise;
}
const digest = data => createHash("sha256").update(data).digest("hex");
export function ipKey(request) {
  // ONLY trusted Nginx is permitted to supply X-Real-IP. It must overwrite
  // incoming headers. Missing/invalid values share a global restrictive pool.
  const source = request.headers.get("x-real-ip") || "unknown";
  const ip = /^[a-fA-F0-9.:]{3,45}$/.test(source) ? source : "unknown";
  return digest("spdecode-ip:v1:" + ip);
}
export async function throttle(redis, key, limit, seconds) {
  const count = await redis.eval(`-- spdecode:throttle:v1
local count = redis.call('INCR', KEYS[1])
if count == 1 or redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return count`, {keys:[key],arguments:[String(seconds)]});
  return count <= limit;
}
export async function reserveChallenge(redis, id, nonce, ip) {
  // The challenge is not bound to the client IP (owner decision
  // 2026-12-22): free-internet VPNs and carrier CGNAT rotate it between
  // challenge and session. `ip` is accepted for call-site compatibility
  // and is neither stored nor compared.
  void ip;
  const value = JSON.stringify({ nonce, created: Date.now() });
  return (await redis.set("spc3:challenge:" + id, value, { EX: 120, NX: true })) === "OK";
}
export async function consumeChallenge(redis, id, ip) {
  const raw = await redis.getDel("spc3:challenge:" + id);
  if (!raw) return null;
  const parsed = JSON.parse(raw);
  void ip; // See reserveChallenge: no IP binding, server-clock expiry only.
  if (Date.now() - parsed.created > 120_000 || parsed.created > Date.now() + 5000) return null;
  return parsed;
}
export async function rememberSession(redis, jti, exp) {
  return (await redis.set("spc3:session:" + jti, "1", { EX: Math.max(1, exp - Math.floor(Date.now()/1000)), NX: true })) === "OK";
}
export async function sessionExists(redis, jti) {
  return (await redis.get("spc3:session:" + jti)) === "1";
}
/* Redis Lua ensures that at most limits.maxActivePerSession worker requests per session run at
 * the same time, including if multiple Next.js instances are serving traffic.
 * Every lease has a TTL so a crash cannot hold the slot indefinitely.
 */
const reserveScript = `
local value = ARGV[1]
local limit = tonumber(ARGV[2])
for _, key in ipairs(KEYS) do redis.call('ZREMRANGEBYSCORE', key, '-inf', tonumber(ARGV[3])) end
-- A full individual session is a client limit (429); globally busy workers
-- are temporarily unavailable (503), not evidence that this user overused the API.
if redis.call('ZCARD', KEYS[1]) >= limit then return 0 end
if redis.call('ZCARD', KEYS[2]) >= tonumber(ARGV[6]) then return -1 end
for _, key in ipairs(KEYS) do
  redis.call('ZADD', key, ARGV[4], value)
  redis.call('EXPIRE', key, ARGV[5])
end
return 1
`;
export async function reserveSlot(redis, jti, requestId) {
  const result = await redis.eval(reserveScript, {
    keys: ["spc3:active:" + jti, "spsec:active:global"],
    arguments: [requestId, String(limits.maxActivePerSession), String(Date.now() - 300000), String(Date.now()), "300", "48"],
  });
  if (result === -1) throw Object.assign(new Error("Global worker capacity exhausted"), {code:"ENGINE_UNAVAILABLE"});
  return result === 1;
}
export async function releaseSlot(redis, jti, requestId) {
  await redis.zRem("spc3:active:" + jti, requestId);
  await redis.zRem("spsec:active:global", requestId);
}

