export const routes=Object.freeze({
  4:"npvs/identity",5:"decode/file",6:"decode/text",7:"decode/import/cloud",
  8:"decode/import/http-custom",9:"decode/import/catalog/remote",10:"server-vpn/catalog",
  11:"server-vpn/icon",12:"server-vpn/decode",13:"server-vpn/watch",14:"whats-new",15:"telemetry",17:"notifications",18:"feedback",19:"server-vpn/manifest",20:"server-vpn/chunk",
  21:"apk-qa/start",22:"apk-qa/chunk",23:"apk-qa/finish",24:"apk-qa/result",
  25:"app-analysis/preflight",26:"app-analysis/start",27:"app-analysis/chunk",
  28:"app-analysis/finish",29:"app-analysis/status",30:"app-analysis/history",31:"ads/report",
});
// The route taxonomy is security-sensitive: none of these operations may
// spend the decoder's per-device or daily quota. Metadata remains authenticated,
// PoP-bound and replay protected, with an independent high safety ceiling.
export const metadata=new Set([10,11,13,14,15,16,17,18,19,20,24,25,29,30,31]);
export const uploads=new Set([22,27]);
export const analysisJobs=new Set([21,23,26,28]);
export const decodeWork=new Set([4,5,6,7,8,9,12]);
// Op 31 (ads impression report) is fully unmetered by owner decision: no
// edge ceiling, no metadata/session throttle, no decoder work budget, and
// it must never answer 429. Authentication, PoP replay protection, HPKE
// and the 4 KiB body bound still apply — those are not rate limits.
export const unmetered=new Set([31]);
export const rateClass=op=>unmetered.has(op)?"ads":metadata.has(op)?"metadata":uploads.has(op)?"upload":
  analysisJobs.has(op)?"analysis":decodeWork.has(op)?"decode":"admission";
// Operation 10 carries up to 500 known icon hashes (~34 KiB) plus, for the
// one-request differential catalog, up to 500 known app hashes (~43 KiB);
// 96 KiB bounds both with the route cap. Legacy bodies are far smaller.
// Op 31 also accepts a batched backlog {events:[...]} (Android sends up to
// 32 reports per request; the handler caps the batch at 128), and op 15
// accepts a batched error queue {type:"error-batch",reports:[...]} (up to
// 20 sanitized reports). Both stay unmetered/once-charged as before; these
// are only body-size bounds, never rate limits.
// Op 26 (app-analysis/start) may carry the optional stage-2 inputs
// (<=73,728 chars) plus a stage-3 sample file of up to 2 MiB as Base64
// (~2.8 MB) inside the HPKE-encrypted JSON, on top of the account and
// integrity tokens: 4 MiB bounds that worst case with headroom. The
// handler (lib/app-analysis.mjs) still validates every field strictly;
// this is only the transport ceiling, never a rate limit.
export const APP_ANALYSIS_START_BODY_LIMIT=4*1024*1024;
export const bodyLimit=op=>op===22||op===27?3*1024*1024:op===26?APP_ANALYSIS_START_BODY_LIMIT:op===5?11*1024*1024:op===6?1024*1024:op===2?80000:op===18?16384:op===10?98304:op===31?65536:op===15?32768:4096;
