-- Support screenshot attachments: at most one still image per message.
-- Image bytes are AES-256-GCM encrypted before persistence (same key as the
-- message text, AAD bound to thread+message+attachment+type+dimensions);
-- only metadata below is ever returned in message listings. Deleting the
-- account/thread/message cascades the attachment away with it.
CREATE TABLE IF NOT EXISTS spdecode_shop.support_attachments (
 id uuid PRIMARY KEY,
 message_id uuid NOT NULL UNIQUE
   REFERENCES spdecode_shop.support_messages(id) ON DELETE CASCADE,
 thread_id uuid NOT NULL
   REFERENCES spdecode_shop.support_threads(id) ON DELETE CASCADE,
 mime_type varchar(16) NOT NULL
   CHECK(mime_type IN ('image/jpeg','image/png','image/webp')),
 byte_size integer NOT NULL CHECK(byte_size BETWEEN 1 AND 2097152),
 width integer NOT NULL CHECK(width BETWEEN 1 AND 8192),
 height integer NOT NULL CHECK(height BETWEEN 1 AND 8192),
 sha256 char(64) NOT NULL CHECK(sha256 ~ '^[a-f0-9]{64}$'),
 nonce bytea NOT NULL CHECK(octet_length(nonce)=12),
 auth_tag bytea NOT NULL CHECK(octet_length(auth_tag)=16),
 ciphertext bytea NOT NULL CHECK(octet_length(ciphertext) BETWEEN 1 AND 2097152),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS support_attachments_thread
 ON spdecode_shop.support_attachments(thread_id,created_at ASC,id ASC);
REVOKE ALL ON spdecode_shop.support_attachments FROM PUBLIC;
