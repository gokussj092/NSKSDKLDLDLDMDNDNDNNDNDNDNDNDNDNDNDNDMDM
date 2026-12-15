import {apkDownloadResponse} from '../../../lib/apk-descarga.mjs';

// Exclusive bot APK download route: /apk-descarga/<token> on spdecode.xyz.
// Deliberately outside /api/ and unrelated to the app-analysis downloads.
export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(request, {params}) {
  const {token} = await params;
  return apkDownloadResponse(request, token);
}

export async function HEAD(request, {params}) {
  const {token} = await params;
  return apkDownloadResponse(request, token);
}
