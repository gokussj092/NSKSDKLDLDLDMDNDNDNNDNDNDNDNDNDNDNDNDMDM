import {safe,reply} from '../../../../../lib/commerce/config.mjs';
import {verifyBotToken,listRecentBotJobs} from '../../../../../lib/app-analysis.mjs';
export const runtime='nodejs';
export const dynamic='force-dynamic';
// Bot-only (Yamada): recent job metadata (jobId/package/status/result
// hash) to identify a terminal job before correcting its deliverable.
// Never returns account ids, download URLs or input links.
export const GET=request=>safe(async()=>{
 verifyBotToken(request);
 const url=new URL(request.url);
 return reply(await listRecentBotJobs({
  status:url.searchParams.get('status'),
  packageName:url.searchParams.get('packageName')}));
});
