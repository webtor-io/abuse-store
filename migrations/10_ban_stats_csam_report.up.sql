-- ban_stats_daily names kind 7, CSAM_REPORT (an unverified CSAM report);
-- everything else is migration 9's definition. Same columns, so the view is
-- replaced in place.
--
-- Replacing it waits for every query that reads the view; give up after 5 s
-- rather than hang the pod's start behind a long one (the file runs as one
-- implicit transaction, so LOCAL ends with it).
SET LOCAL lock_timeout = '5s';
CREATE OR REPLACE VIEW ban_stats_daily AS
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
		WHEN 6 THEN 'OTHER' WHEN 7 THEN 'CSAM_REPORT' ELSE 'UNKNOWN' END AS kind_name,
	risk_class, actor, port, backfilled,
	CASE WHEN act = 'report' THEN COALESCE(sum(hashes), 0) ELSE count(DISTINCT target) END::bigint AS targets,
	CASE WHEN act = 'report' THEN count(*) ELSE count(DISTINCT NULLIF(notice_id, '')) END::bigint AS notices
FROM picked
GROUP BY day, act, kind, risk_class, actor, port, backfilled;
