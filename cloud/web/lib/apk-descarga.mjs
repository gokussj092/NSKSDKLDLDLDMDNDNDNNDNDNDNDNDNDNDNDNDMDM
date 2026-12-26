// Exclusive temporary APK downloads for the Telegram bot:
//   GET|HEAD https://spdecode.xyz/apk-descarga/<token>
// The bot (spdecode/apk_download.py) writes <token>.apk + <token>.json into a
// dedicated directory mounted read-only here. This route is intentionally
// separate from the app-analysis download routes: no job, account or
// signature, the 256-bit random token in the URL is the only credential.
// There is no public listing: only an exact token resolves, everything
// else is 404. Stored APKs live at most 12 hours (APK_MAX_TTL_SECONDS):
// entries written by older versions with a 7-day expiresAt are refused
// once createdAt + 12 hours passes, and the bot deletes them on its
// periodic sweep. listStoredApks below is panel-only (admin API,
// support.read) and never exposes tokens.
import {createReadStream} from 'node:fs';
import {readFile, readdir, stat} from 'node:fs/promises';
import {join} from 'node:path';
import {Readable} from 'node:stream';

export const APK_DOWNLOAD_TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
export const APK_MAX_TTL_SECONDS = 12 * 3600;

// Real expiry honouring the 12-hour maximum. An invalid createdAt leaves
// expiresAt as the only bound (mirrors effective_expires_at in Python).
export function effectiveExpiresAt(entry) {
  if (Number.isSafeInteger(entry?.createdAt) && entry.createdAt > 0
      && Number.isSafeInteger(entry?.expiresAt)) {
    return Math.min(entry.expiresAt, entry.createdAt + APK_MAX_TTL_SECONDS);
  }
  return entry?.expiresAt;
}

function apkRoot(root) {
  return root || process.env.SPDECODE_APK_DOWNLOAD_ROOT || '/app/apk-descarga';
}

// Panel list of the APKs Pedro stored via Telegram: name, size and dates
// only, never the token (the token is the download credential). Newest
// first; count/total cover every stored pair even past the list cap.
// A missing/unreadable root (not mounted yet) is an empty list, and
// corrupt or half-deleted pairs are skipped, so the panel never breaks.
export async function listStoredApks({root, limit = 200} = {}) {
  const empty = {storedApks: [], storedApkCount: 0, storedApkTotalBytes: 0};
  let names;
  try {
    names = await readdir(apkRoot(root));
  } catch {
    return empty;
  }
  const stems = names
    .filter((name) => name.endsWith('.json')
      && APK_DOWNLOAD_TOKEN_RE.test(name.slice(0, -'.json'.length)))
    .map((name) => name.slice(0, -'.json'.length));
  const entries = await Promise.all(stems.map(async (stem) => {
    try {
      const entry = JSON.parse(
        await readFile(join(apkRoot(root), `${stem}.json`), 'utf8'));
      const details = await stat(join(apkRoot(root), `${stem}.apk`));
      if (!entry || typeof entry !== 'object'
          || typeof entry.fileName !== 'string'
          || !entry.fileName.toLowerCase().endsWith('.apk')
          || !Number.isSafeInteger(entry.createdAt) || entry.createdAt <= 0
          || !Number.isSafeInteger(entry.expiresAt)
          || !details.isFile()) {
        return null;
      }
      return {
        fileName: entry.fileName,
        size: details.size,
        createdAt: entry.createdAt,
        expiresAt: effectiveExpiresAt(entry),
        origin: 'telegram',
      };
    } catch {
      return null;
    }
  }));
  const stored = entries.filter(Boolean)
    .sort((a, b) => b.createdAt - a.createdAt);
  return {
    storedApks: stored.slice(0, limit),
    storedApkCount: stored.length,
    storedApkTotalBytes: stored.reduce((sum, entry) => sum + entry.size, 0),
  };
}
const APK_MIME = 'application/vnd.android.package-archive';

const baseHeaders = {
  'Cache-Control': 'private, no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Robots-Tag': 'noindex, nofollow',
};

function plain(status, text) {
  return new Response(text, {
    status,
    headers: {...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8'},
  });
}

function disposition(filename) {
  const clean = String(filename || 'app.apk')
    .replace(/[\\/\u0000-\u001f\u007f"]/g, '_')
    .slice(0, 180) || 'app.apk';
  const fallback = clean.replace(/[^\x20-\x7e]/g, '_');
  return `attachment; filename="${fallback}"; filename*=UTF-8''${encodeURIComponent(clean)}`;
}

// One byte range only, like the app-analysis input download: resumable
// downloads without multi-range complexity. Returns null for a full body,
// {start,end} for a range, or 'invalid'.
export function parseRange(header, size) {
  if (!header) return null;
  const match = /^bytes=(\d*)-(\d*)$/.exec(String(header).trim());
  if (!match || (match[1] === '' && match[2] === '')) return 'invalid';
  let start;
  let end;
  if (match[1] === '') {
    const suffix = Number(match[2]);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return 'invalid';
    start = Math.max(0, size - suffix);
    end = size - 1;
  } else {
    start = Number(match[1]);
    end = match[2] === '' ? size - 1 : Number(match[2]);
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end || start >= size) {
      return 'invalid';
    }
    end = Math.min(end, size - 1);
  }
  return {start, end};
}

export async function apkDownloadResponse(request, token, {
  root,
  nowSeconds = Math.floor(Date.now() / 1000),
} = {}) {
  root = apkRoot(root);
  if (typeof token !== 'string' || !APK_DOWNLOAD_TOKEN_RE.test(token)) {
    return plain(404, 'Not found');
  }
  let entry;
  let details;
  try {
    entry = JSON.parse(await readFile(join(root, `${token}.json`), 'utf8'));
    details = await stat(join(root, `${token}.apk`));
  } catch {
    return plain(404, 'Not found');
  }
  if (!entry || typeof entry !== 'object'
      || typeof entry.fileName !== 'string'
      || !entry.fileName.toLowerCase().endsWith('.apk')
      || !Number.isSafeInteger(entry.size) || entry.size <= 0
      || !/^[0-9a-f]{64}$/.test(entry.sha256 || '')
      || !Number.isSafeInteger(entry.expiresAt)
      || !details.isFile() || details.size !== entry.size) {
    return plain(404, 'Not found');
  }
  if (effectiveExpiresAt(entry) <= nowSeconds) {
    return plain(410, 'This download link has expired');
  }
  const range = parseRange(request.headers.get('range'), entry.size);
  if (range === 'invalid') {
    return new Response('Range not satisfiable', {
      status: 416,
      headers: {
        ...baseHeaders,
        'Content-Type': 'text/plain; charset=utf-8',
        'Content-Range': `bytes */${entry.size}`,
      },
    });
  }
  const start = range ? range.start : 0;
  const end = range ? range.end : entry.size - 1;
  const headers = {
    ...baseHeaders,
    'Content-Type': APK_MIME,
    'Content-Disposition': disposition(entry.fileName),
    'Content-Length': String(end - start + 1),
    'Accept-Ranges': 'bytes',
    'X-APK-SHA256': entry.sha256,
  };
  if (range) headers['Content-Range'] = `bytes ${start}-${end}/${entry.size}`;
  const status = range ? 206 : 200;
  if (request.method === 'HEAD') return new Response(null, {status, headers});
  const body = Readable.toWeb(
    createReadStream(join(root, `${token}.apk`), {start, end}));
  return new Response(body, {status, headers});
}
