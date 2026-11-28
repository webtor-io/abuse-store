-- Per-day ban statistics over the ban_event journal. The unit is a target: an
-- infohash, or 'fp:<hex>' for a fingerprint-only ban. Days are UTC dates.
--
--   action = 'ban'       a target's first ban of each (kind, risk_class), on the
--                        day of that event: summed over days, a target counts
--                        once per kind however often it was banned or repeated.
--                        An escalation counts in both kinds.
--   action = 'first_ban' a target's first ban of any kind, with that event's kind.
--   action = 'report'    reports that ban nothing: targets = hashes reported,
--                        notices = reports.
--   any other action     targets = distinct targets that day, notices = distinct
--                        non-empty notice ids that day.
--
-- The earliest ban counts whether or not it was backfilled, so a re-ban of a
-- backfilled target is not a new ban. For 'ban' and 'first_ban' the actor, port
-- and backfilled flag are those of that first event.
CREATE VIEW ban_stats_daily AS
WITH ev AS (
	SELECT event_id, at, (at AT TIME ZONE 'UTC')::date AS day, action, kind, risk_class,
		actor, port, backfilled, notice_id, hashes,
		CASE WHEN infohash <> '' THEN infohash
		     WHEN fingerprint IS NOT NULL THEN 'fp:' || encode(fingerprint, 'hex') END AS target
	FROM ban_event
), picked AS (
	SELECT 'ban'::text AS act, * FROM (
		SELECT DISTINCT ON (target, kind, risk_class) *
		FROM ev WHERE action = 'ban' AND target IS NOT NULL
		ORDER BY target, kind, risk_class, at, event_id
	) b
	UNION ALL
	SELECT 'first_ban', * FROM (
		SELECT DISTINCT ON (target) *
		FROM ev WHERE action = 'ban' AND target IS NOT NULL
		ORDER BY target, at, event_id
	) f
	UNION ALL
	SELECT action, * FROM ev WHERE action NOT IN ('ban')
)
SELECT day, act AS action, kind,
	CASE kind WHEN 0 THEN 'UNSPECIFIED' WHEN 1 THEN 'CSAM' WHEN 2 THEN 'RISK_CLASS'
		WHEN 3 THEN 'COPYRIGHT' WHEN 4 THEN 'INTIMATE_IMAGE' WHEN 5 THEN 'MALWARE'
		WHEN 6 THEN 'OTHER' ELSE 'UNKNOWN' END AS kind_name,
	risk_class, actor, port, backfilled,
	CASE WHEN act = 'report' THEN COALESCE(sum(hashes), 0) ELSE count(DISTINCT target) END::bigint AS targets,
	CASE WHEN act = 'report' THEN count(*) ELSE count(DISTINCT NULLIF(notice_id, '')) END::bigint AS notices
FROM picked
GROUP BY day, act, kind, risk_class, actor, port, backfilled;
