#!/usr/bin/env bash
# Re-read the analyser's whole public corpus into D1, newest to oldest, in chunks.
#
# The hourly export only reads samples newer than its watermark. When the
# analyser drops values it used to report (stricter false-positive guards plus
# its `app.ioc_cleanup`), the samples already in D1 keep the old values until
# they are read again. Each chunk replaces its samples' indicators as a set, so
# one pass over the corpus brings D1 in line with the analyser.
#
# It never writes sample_state, so the hourly run's watermark is untouched and
# the two may run at the same time: a sample read by both is replaced twice
# with the same set.
#
# Run it once, by hand, as the threatpulse user with its environment, e.g.:
#   sudo systemd-run --uid=threatpulse --wait --collect \
#     -p EnvironmentFile=/home/threatpulse/threat-pulse.env \
#     -E HOME=/home/threatpulse /home/threatpulse/app/deploy/backfill-samples.sh
# Four API calls per sample under a 120-per-minute limit: ~10k samples take ~6 h.
# Interrupted, it prints where it stopped; pass that back as BEFORE to resume.
set -euo pipefail

APP_DIR="${APP_DIR:-$HOME/app}"
ANALYZER_URL="${ANALYZER_URL:-http://127.0.0.1:18080}"
CHUNK="${CHUNK:-400}"
# Later than any finished_at, so the first chunk starts at the newest sample.
BEFORE="${BEFORE:-9999-12-31T23:59:59Z}"
export PATH="$HOME/.local/bin:$PATH"

cd "$APP_DIR"

for name in CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID; do
  if [ -z "${!name:-}" ]; then
    echo "$name is not set; nothing can be pushed" >&2
    exit 1
  fi
done

if command -v python3 >/dev/null 2>&1; then
  run_py() { python3 "$@"; }
else
  run_py() { uv run python "$@"; }
fi

sql="$(mktemp --suffix=.sql)"
summary="$(mktemp)"
trap 'rm -f "$sql" "$summary"' EXIT

before="$BEFORE"
total=0
while :; do
  if ! uv run soc-news-parser export-samples \
      --analyzer-url "$ANALYZER_URL" \
      --max-samples "$CHUNK" \
      --before "$before" \
      --output "$sql" 2>"$summary"; then
    cat "$summary" >&2
    echo "export failed; resume with BEFORE=$before" >&2
    exit 1
  fi
  # Read every chunk's summary strictly. Unparsable output, or any read that
  # failed, stops the run before the push: pushing a chunk with skipped samples
  # would move the cursor past them, and a re-read whose summary call failed would
  # overwrite good md5/sha1/family columns with NULL. A retried chunk is idempotent.
  if ! count="$(run_py deploy/first_field.py --plain samples < "$summary")" ||
     ! failures="$(run_py deploy/first_field.py --plain failures < "$summary")" ||
     ! exhausted="$(run_py deploy/first_field.py --plain exhausted < "$summary")" ||
     [ -z "$count" ] || [ "$failures" != "[]" ]; then
    cat "$summary" >&2
    echo "unreadable summary or failed reads; resume with BEFORE=$before" >&2
    exit 1
  fi
  if [ "$count" != "0" ]; then
    if ! npx --yes wrangler@3 d1 execute soc-iocs \
        --config deploy/worker/wrangler.toml --remote --file "$sql"; then
      echo "push failed; resume with BEFORE=$before" >&2
      exit 1
    fi
    total=$((total + count))
    echo "pushed ${count} sample(s) finished at or before ${before}; ${total} so far"
  fi
  # Done only when the feed itself ran out. The exported count cannot say so: a
  # run keeps one job per file, so a chunk of feed rows can export fewer samples.
  if [ "$exhausted" = "True" ]; then
    echo "backfill complete: ${total} sample(s) re-read"
    exit 0
  fi
  # `oldest` is the oldest feed row consumed, so the cursor moves past duplicate
  # jobs too. The boundary is inclusive; a cursor that cannot move means a whole
  # chunk shares one stamp, which would loop forever.
  if ! oldest="$(run_py deploy/first_field.py --plain oldest < "$summary")" ||
     [ -z "$oldest" ] || [ "$oldest" = "$before" ]; then
    cat "$summary" >&2
    echo "cannot move past BEFORE=$before (raise CHUNK if one stamp fills a chunk)" >&2
    exit 1
  fi
  before="$oldest"
done
