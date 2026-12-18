import {safe,reply,jsonBody} from '../../../../../../lib/commerce/config.mjs';
import {verifyBotToken,replaceJobResult} from '../../../../../../lib/app-analysis.mjs';
export const runtime='nodejs';
export const dynamic='force-dynamic';
// Bot-only (Yamada): replace the deliverable of a COMPLETED /
// COMPLETED_PARTIAL job with a corrected result.zip. Never re-charges,
// releases or re-reserves the credit and never changes the job status;
// idempotent on the result SHA-256 and audited per version. Same body
// limit as complete.
export const POST=async(request,{params})=>safe(async()=>{
 verifyBotToken(request);
 const {jobId}=await params;
 const body=await jsonBody(request,48*1024*1024);
 return reply(await replaceJobResult(jobId,body));
});
