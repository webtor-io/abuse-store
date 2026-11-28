-- What kind of ban a row is, who asked for it and through which port, plus a
-- journal of every decision.
--
-- Every new abuse column is NOT NULL with a DEFAULT: during a rollout the
-- previous image keeps inserting rows that omit them, and they must land as
-- "unspecified" rather than fail. Its reads list model columns explicitly, so
-- the extra columns do not disturb it. kind is the proto Kind number (0 =
-- unspecified); kind_backfilled marks a kind set after the fact on old rows.
--
-- ALTER TABLE takes an exclusive lock on abuse: behind a session that holds
-- any lock on it (one idle in a transaction), it would queue, every read and
-- write of abuse would queue behind it, and the pod would hang at start. Give
-- up after 5 s instead, failing the start. The migrator sends this file as one
-- simple query, which Postgres runs as one implicit transaction, so LOCAL
-- holds for the whole file and ends with it: the pooled connection keeps its
-- own lock_timeout.
SET LOCAL lock_timeout = '5s';
ALTER TABLE abuse ADD COLUMN kind smallint NOT NULL DEFAULT 0;
ALTER TABLE abuse ADD COLUMN risk_class text NOT NULL DEFAULT '';
ALTER TABLE abuse ADD COLUMN actor text NOT NULL DEFAULT '';
ALTER TABLE abuse ADD COLUMN port text NOT NULL DEFAULT '';
ALTER TABLE abuse ADD COLUMN kind_backfilled boolean NOT NULL DEFAULT false;

-- Append-only: one row per decision (ban, repeat, exempt, lift, ...), written
-- in the same transaction as the change it records. A target is an infohash,
-- or a bare fingerprint when the report is about a payload only (infohash '').
-- A report that bans nothing is journaled too, with no hashes or text.
CREATE TABLE ban_event (
	event_id    bigserial PRIMARY KEY,
	at          timestamptz NOT NULL DEFAULT clock_timestamp(),
	action      text NOT NULL,
	infohash    text NOT NULL DEFAULT '',
	fingerprint bytea CHECK (fingerprint IS NULL OR length(fingerprint) = 32),
	notice_id   text NOT NULL DEFAULT '',
	kind        smallint NOT NULL DEFAULT 0,
	risk_class  text NOT NULL DEFAULT '',
	actor       text NOT NULL DEFAULT '',
	port        text NOT NULL DEFAULT '',
	reason      text NOT NULL DEFAULT '',
	cause       smallint,
	source      smallint,
	hashes      integer NOT NULL DEFAULT 0,
	backfilled  boolean NOT NULL DEFAULT false
);
CREATE INDEX ban_event_at_idx ON ban_event (at);
CREATE INDEX ban_event_infohash_idx ON ban_event (infohash);
CREATE INDEX ban_event_action_at_idx ON ban_event (action, at);
