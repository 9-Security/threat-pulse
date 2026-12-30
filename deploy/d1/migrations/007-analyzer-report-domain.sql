-- The analyser was renamed from malware.nine-security.com to
-- threatanalyzer.nine-security.com on 2026-10-27, and the old name no longer
-- resolves. The sample export is incremental (it reads only past its high-water
-- mark), so rows written before the fix keep the dead link until rewritten here.
--
-- Data only, no schema change: safe to re-run, a second run matches no rows.

UPDATE sample_analysis
SET report_url = 'https://threatanalyzer.nine-security.com/'
    || substr(report_url, length('https://malware.nine-security.com/') + 1)
WHERE report_url LIKE 'https://malware.nine-security.com/%';

UPDATE sample_state
SET analyzer = 'https://threatanalyzer.nine-security.com'
WHERE analyzer = 'https://malware.nine-security.com';

INSERT OR REPLACE INTO schema_migrations (id, applied_at)
VALUES ('007-analyzer-report-domain', datetime('now'));
