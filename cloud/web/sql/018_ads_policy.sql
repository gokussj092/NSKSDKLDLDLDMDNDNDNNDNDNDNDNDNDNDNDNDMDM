-- Server-linked ads policy (2026-12-13): the server, not the APK, decides
-- whether a successful free decode must show an interstitial, and keeps the
-- counters in PostgreSQL. Additive only; the policy stays OFF until
-- SPDECODE_ADS_SERVER_POLICY_ENABLED=true is set on the server, so applying
-- this migration changes no user-visible behaviour by itself.
--
-- Identity is the device key hash sha256(claims.key) from the bound V2
-- session (never a client-supplied id). account_id is recorded when the
-- decode carried a verified account token; it is used for the ads-free
-- entitlement check and token binding, never as the counter key, so logging
-- out does not reset the counters.
CREATE TABLE IF NOT EXISTS spdecode_shop.ads_state (
 device_hash text PRIMARY KEY CHECK(device_hash ~ '^[0-9a-f]{64}$'),
 account_id text,
 total_decodes bigint NOT NULL DEFAULT 0 CHECK(total_decodes>=0),
 day date,
 day_decodes integer NOT NULL DEFAULT 0 CHECK(day_decodes>=0),
 day_required integer NOT NULL DEFAULT 0 CHECK(day_required>=0),
 last_required_at timestamptz,
 last_displayed_at timestamptz,
 missed integer NOT NULL DEFAULT 0 CHECK(missed>=0),
 blocked_until timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now()
);
-- One row per issued required-ad token. Only the SHA-256 digest is stored;
-- the opaque token itself travels once, inside the HPKE-sealed decode
-- response, and is single-use for counting (reports are idempotent).
CREATE TABLE IF NOT EXISTS spdecode_shop.ads_tokens (
 token_digest text PRIMARY KEY CHECK(token_digest ~ '^[0-9a-f]{64}$'),
 device_hash text NOT NULL REFERENCES spdecode_shop.ads_state(device_hash) ON DELETE CASCADE,
 account_id text,
 state text NOT NULL DEFAULT 'issued'
   CHECK(state IN ('issued','displayed','closed','skipped','expired')),
 reason text CHECK(reason IS NULL OR reason ~ '^[a-z_]{3,32}$'),
 missed_counted boolean NOT NULL DEFAULT false,
 issued_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL,
 reported_at timestamptz,
 displayed_at timestamptz,
 closed_at timestamptz
);
CREATE INDEX IF NOT EXISTS ads_tokens_device_state
 ON spdecode_shop.ads_tokens(device_hash,state,expires_at);
CREATE INDEX IF NOT EXISTS ads_tokens_expiry
 ON spdecode_shop.ads_tokens(expires_at) WHERE state='issued';
REVOKE ALL ON ALL TABLES IN SCHEMA spdecode_shop FROM PUBLIC;
