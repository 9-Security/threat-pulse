"""The sample side of the corpus: values the malware analyser found in a file.

The analyser at threatanalyzer.nine-security.com holds what this collector cannot: a
file, and what static analysis says about it. Its indicators are read here and
pushed to the same D1 database the news side uses, so one lookup can answer from
both -- while saying which side answered, because the two claims differ in
strength.

**Read over the analyser's HTTP API, not its database.** Its Postgres runs in a
container with no published port, the API already restricts every listing to
`visibility = 'public'`, and going through it means this exporter holds no
credential for, and takes no lock on, the production database of a live public
service. Unauthenticated reads are capped at 120 a minute per address, so
requests are paced under that.

Normalisation is the news side's own: `_normalize` from `evidence` and
`registrable_domain` from `publicsuffix`. Anything else and the same domain would
hit on one side and miss on the other, which is the failure a merged lookup makes
hardest to notice.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterator, Sequence

import httpx

from .evidence import _hash_type, _normalize
from .parser import _is_public_address
from .publicsuffix import registrable_domain

ANALYZER_BASE_URL = "http://127.0.0.1:18080"
# Waits before the second and third attempt of a read that failed transiently.
RETRY_BACKOFF_SECONDS = (2.0, 8.0)
# The analyser's public address. It was malware.nine-security.com until the
# 2026-10-27 rename; that name no longer resolves, so a link built on it is dead.
# site_export reads this too, so the website and D1 cannot disagree about it.
REPORT_URL_TEMPLATE = "https://threatanalyzer.nine-security.com/s/{sha256}"

# Unauthenticated reads are limited to 120 a minute per address. Staying under it
# rather than at it leaves room for a human using the site from the same host.
REQUESTS_PER_MINUTE = 90

# The analyser's feed caps a page at 100.
PAGE_SIZE = 100

# A value longer than this is not an indicator anyone will submit; the analyser's
# `strings` integration occasionally emits very long paths.
MAX_VALUE_CHARS = 512

# Types served by value. `hash` is split by length so a caller's md5 meets the
# same type name the news side uses. `mutex`, `path`, `email` and `registry` have
# no news-side counterpart and are answered by the sample side alone.
PASSTHROUGH_TYPES = frozenset({"domain", "ip", "url", "mutex", "path", "email", "registry"})
# Artefacts with no news-side counterpart, answered by the sample side alone and
# stored verbatim.
PASSTHROUGH_ARTEFACTS = frozenset({"mutex", "path", "email", "registry"})


@dataclass(frozen=True)
class SampleIndicator:
    """One value found in one sample."""

    sha256: str
    indicator_type: str
    value: str
    confidence: int
    integration: str | None
    tags: tuple[str, ...]
    first_seen_at: str
    registrable_lc: str | None


@dataclass(frozen=True)
class SampleAnalysis:
    """One analysed sample: how to reach it by any hash, and what it is."""

    sha256: str
    md5: str | None
    sha1: str | None
    size_bytes: int | None
    file_type: str | None
    submitted_at: str | None
    finished_at: str | None
    verdict: str | None
    verdict_score: int | None
    family: str | None
    family_confidence: int | None
    attack_techniques: tuple[str, ...]
    ioc_total: int | None
    indicators: tuple[SampleIndicator, ...]

    @property
    def report_url(self) -> str:
        return REPORT_URL_TEMPLATE.format(sha256=self.sha256)


class AnalyzerError(RuntimeError):
    """The analyser could not be read. One sample's failure is not this."""


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _served_type(kind: str, value: str) -> str | None:
    """The type name this value is served under, or None to drop it."""
    if kind == "hash":
        try:
            return _hash_type(value)
        except KeyError:
            # Not a hash length anyone queries -- imphash, ssdeep and the like
            # arrive here and are not looked up by value.
            return None
    return kind if kind in PASSTHROUGH_TYPES else None


def _usable(indicator_type: str, value: str) -> bool:
    """Whether the service could ever answer about this value.

    A private or reserved address is refused at query time, so holding one is
    holding something unreachable. Everything else is kept: an exclusion is the
    query's job, and `excluded_values` already answers it for both sides.
    """
    if not value or len(value) > MAX_VALUE_CHARS:
        return False
    if indicator_type == "ip":
        return _is_public_address(value)
    return True


class AnalyzerClient:
    """The analyser's public read API, paced under its rate limit."""

    def __init__(
        self,
        base_url: str = ANALYZER_BASE_URL,
        *,
        client: httpx.Client | None = None,
        page_size: int = PAGE_SIZE,
        requests_per_minute: int = REQUESTS_PER_MINUTE,
        sleep: Callable[[float], None] = time.sleep,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.client = client or httpx.Client(
            timeout=timeout, headers={"user-agent": "threat-pulse sample export"}
        )
        self.page_size = max(1, min(page_size, PAGE_SIZE))
        self._interval = 60.0 / requests_per_minute if requests_per_minute > 0 else 0.0
        self._sleep = sleep
        self._last_call = 0.0
        self.failures: list[str] = []
        # Where the last `recent` walk got to, in feed rows rather than exported
        # samples: a run keeps one job per file, so the samples it exports can
        # stop short of the rows it consumed. A backfill continues from
        # `oldest_consumed` and is done only when `exhausted` says the feed ended.
        self.oldest_consumed: str | None = None
        self.exhausted = False

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> AnalyzerClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """One read, retried on what passes on its own: a timeout, a 429, a 5xx.

        A backfill makes tens of thousands of these over hours and stops at the
        first failure, so a single blip must not end it. A 4xx other than 429 is
        an answer, not a blip, and fails at once.
        """
        for attempt, backoff in enumerate((*RETRY_BACKOFF_SECONDS, None)):
            if self._interval:
                waited = time.monotonic() - self._last_call
                if 0 <= waited < self._interval:
                    self._sleep(self._interval - waited)
            self._last_call = time.monotonic()
            try:
                response = self.client.get(f"{self.base_url}{path}", params=params)
                response.raise_for_status()
                return response.json()
            except httpx.HTTPStatusError as error:
                status = error.response.status_code
                if backoff is None or (status != 429 and status < 500):
                    raise AnalyzerError(f"{path}: {error}") from error
            except httpx.TransportError as error:
                if backoff is None:
                    raise AnalyzerError(f"{path}: {error}") from error
            except (httpx.HTTPError, ValueError) as error:
                raise AnalyzerError(f"{path}: {error}") from error
            self._sleep(backoff)
        raise AssertionError("unreachable")  # pragma: no cover

    def recent(
        self,
        *,
        stop_at: str | None = None,
        max_samples: int | None = None,
        before: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Finished public jobs, newest first, until `stop_at` is reached.

        The feed is ordered by `finished_at` descending, so a run stops at the
        last run's high water mark instead of reading the whole corpus again.
        `before` skips everything that finished after it, which is how a
        backfill walks the older corpus in bounded chunks.
        """
        seen = 0
        offset = 0
        self.oldest_consumed = None
        self.exhausted = False
        while True:
            payload = self._get(
                "/api/feed/recent", {"limit": self.page_size, "offset": offset}
            )
            items = payload.get("items") if isinstance(payload, dict) else payload
            # Only a real empty list is the end of the feed; any other shape would
            # read as "nothing left" and end a backfill early.
            if not isinstance(items, list):
                raise AnalyzerError("/api/feed/recent: expected a list of items")
            if not items:
                self.exhausted = True
                return
            for item in items:
                if not isinstance(item, dict) or not _text(item.get("sha256")):
                    continue
                finished = _text(item.get("finished_at")) or _text(item.get("submitted_at"))
                if stop_at and finished and finished <= stop_at:
                    return
                # `>`, not `>=`: a sample sharing the previous chunk's oldest stamp is
                # read again rather than skipped; a re-read changes nothing.
                if before and (not finished or finished > before):
                    continue
                if finished and (self.oldest_consumed is None or finished < self.oldest_consumed):
                    self.oldest_consumed = finished
                yield item
                seen += 1
                if max_samples is not None and seen >= max_samples:
                    return
            offset += len(items)

    def sample_of(self, sample_id: str) -> dict[str, Any]:
        """The sample's own record, which is the only place md5 and sha1 appear.

        The feed carries sha256 alone, so without this a caller could not arrive
        by md5 -- the one lookup the news side can never answer. Sample ids come
        from the public feed, so this never asks for a sample the feed withheld.
        """
        payload = self._get(f"/api/samples/{sample_id}")
        return payload if isinstance(payload, dict) else {}

    def indicators_of(self, job_id: str) -> list[dict[str, Any]]:
        # The analyser caps this at 2,000, highest confidence first, with no
        # offset; D1 mirrors that top set, which is also all it ever held.
        payload = self._get(f"/api/jobs/{job_id}/iocs", {"limit": 2000})
        # An empty set now replaces what D1 holds, so an answer of the wrong shape
        # must not read as "this sample has no indicators".
        if not isinstance(payload, list):
            raise AnalyzerError(f"/api/jobs/{job_id}/iocs: expected a list")
        return [row for row in payload if isinstance(row, dict)]

    def summary_of(self, job_id: str) -> dict[str, Any]:
        payload = self._get(f"/api/jobs/{job_id}/threat-intel-summary")
        return payload if isinstance(payload, dict) else {}

    def techniques_of(self, job_id: str) -> tuple[str, ...]:
        payload = self._get(f"/api/jobs/{job_id}/attack-summary")
        techniques = payload.get("techniques") if isinstance(payload, dict) else None
        if not isinstance(techniques, list):
            return ()
        ids: list[str] = []
        for entry in techniques:
            found = _text(entry.get("technique_id") or entry.get("id")) if isinstance(entry, dict) else _text(entry)
            if found and found not in ids:
                ids.append(found)
        return tuple(ids)


def _indicators_for(
    sha256: str, rows: Sequence[dict[str, Any]]
) -> tuple[SampleIndicator, ...]:
    """Normalised indicators for one sample, strongest reading of each value kept.

    The analyser records a value once per extraction, so the same domain can
    arrive from `config_extractor` and from `strings`. The row kept is the one
    with the highest confidence, because that is the claim the answer makes.
    """
    best: dict[tuple[str, str], SampleIndicator] = {}
    for row in rows:
        raw = _text(row.get("value"))
        kind = _text(row.get("ioc_type"))
        if not raw or not kind:
            continue
        served = _served_type(kind, raw)
        if served is None:
            continue
        # An artefact is stored as the analyser recorded it. `_normalize` strips
        # trailing punctuation, which would cut the closing brace off a GUID mutex
        # and leave a value no caller can ever match.
        value = raw.strip() if served in PASSTHROUGH_ARTEFACTS else _normalize(raw, served)
        if not _usable(served, value):
            continue
        tags = row.get("tags")
        indicator = SampleIndicator(
            sha256=sha256,
            indicator_type=served,
            value=value,
            confidence=int(row.get("confidence") or 0),
            integration=_text(row.get("source_integration_id")),
            tags=tuple(str(tag) for tag in tags) if isinstance(tags, list) else (),
            first_seen_at=_text(row.get("first_seen_at")) or "",
            registrable_lc=(registrable_domain(value) or None) if served == "domain" else None,
        )
        key = (served, value.lower())
        current = best.get(key)
        if current is None or indicator.confidence > current.confidence:
            best[key] = indicator
    return tuple(best[key] for key in sorted(best))


def collect_samples(
    client: AnalyzerClient,
    *,
    stop_at: str | None = None,
    max_samples: int | None = None,
    before: str | None = None,
) -> list[SampleAnalysis]:
    """Read new samples and their indicators.

    A sample whose summary cannot be read is still exported, with its indicators
    and no summary: the values are the part a lookup needs, and losing them
    because one endpoint failed would be the worse outcome. The failure is
    recorded on the client so the caller can report it.
    """
    samples: list[SampleAnalysis] = []
    seen: set[str] = set()
    for item in client.recent(stop_at=stop_at, max_samples=max_samples, before=before):
        sha256 = _text(item.get("sha256"))
        job_id = _text(item.get("job_id"))
        if not sha256 or not job_id:
            continue
        # The feed has one row per job, newest first, and a file submitted again
        # gets a new job. The first row is the sample's current analysis; an older
        # job's set must not be merged into it or replace it.
        if sha256.lower() in seen:
            continue
        seen.add(sha256.lower())
        try:
            rows = client.indicators_of(job_id)
        except AnalyzerError as error:
            client.failures.append(f"indicators {sha256[:12]}: {error}")
            continue
        summary: dict[str, Any] = {}
        techniques: tuple[str, ...] = ()
        try:
            summary = client.summary_of(job_id)
            techniques = client.techniques_of(job_id)
        except AnalyzerError as error:
            client.failures.append(f"summary {sha256[:12]}: {error}")
        record: dict[str, Any] = {}
        sample_id = _text(item.get("sample_id"))
        if sample_id:
            try:
                record = client.sample_of(sample_id)
            except AnalyzerError as error:
                client.failures.append(f"sample {sha256[:12]}: {error}")
        verdict = item.get("verdict") if isinstance(item.get("verdict"), dict) else {}
        samples.append(
            SampleAnalysis(
                sha256=sha256.lower(),
                md5=(_text(record.get("md5")) or "").lower() or None,
                sha1=(_text(record.get("sha1")) or "").lower() or None,
                size_bytes=next(
                    (v for v in (record.get("size_bytes"), item.get("size_bytes")) if isinstance(v, int)),
                    None,
                ),
                file_type=_text(item.get("file_type")) or _text(record.get("mime")),
                submitted_at=_text(item.get("submitted_at")) or _text(record.get("uploaded_at")),
                finished_at=_text(item.get("finished_at")),
                verdict=_text(summary.get("verdict_label")) or _text(verdict.get("label")),
                verdict_score=summary.get("verdict_score") if isinstance(summary.get("verdict_score"), int) else None,
                family=_text(summary.get("family")),
                family_confidence=summary.get("family_confidence")
                if isinstance(summary.get("family_confidence"), int)
                else None,
                attack_techniques=techniques,
                ioc_total=summary.get("ioc_total") if isinstance(summary.get("ioc_total"), int) else None,
                indicators=_indicators_for(sha256.lower(), rows),
            )
        )
    return samples


def _sql_literal(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return repr(value)
    return "'" + str(value).replace("'", "''") + "'"


def _row(values: Sequence[Any]) -> str:
    return "(" + ", ".join(_sql_literal(item) for item in values) + ")"


SAMPLE_ANALYSIS_COLUMNS = (
    "sha256, md5, sha1, size_bytes, file_type, submitted_at, finished_at, "
    "verdict, verdict_score, family, family_confidence, attack_techniques, "
    "ioc_total, report_url, ingested_at"
)
SAMPLE_INDICATOR_COLUMNS = (
    "sha256, indicator_type, value, confidence, integration, tags, "
    "first_seen_at, registrable_lc"
)

# One statement per 200 rows: D1 runs the file as one batch and a single
# statement with thousands of tuples is what its parser chokes on first.
BATCH_ROWS = 200


def _newer_in_d1(finished_by_sha: dict[str, str | None], sha256s: Sequence[str]) -> str:
    """The samples among these that D1 already holds from a later analysis.

    A backfill walks from new to old, and the hourly run may land a new job for
    a file while the backfill is still behind it; either way an older analysis
    can arrive after a newer one. Every write below skips these samples, so the
    newest analysis always wins whatever order the pushes land in. An incoming
    analysis without a stamp loses to any stored one; a stored row without a
    stamp is replaced.
    """
    pairs = ", ".join(
        f"({_sql_literal(s)}, {_sql_literal(finished_by_sha.get(s))})" for s in sha256s
    )
    return (
        "(SELECT a.sha256 FROM sample_analysis AS a "
        f"JOIN (VALUES {pairs}) AS incoming ON a.sha256 = incoming.column1 "
        "WHERE a.finished_at > incoming.column2 "
        "OR (incoming.column2 IS NULL AND a.finished_at IS NOT NULL))"
    )


def _guarded_insert_batches(
    rows: Sequence[Sequence[Any]],
    table: str,
    columns: str,
    finished_by_sha: dict[str, str | None],
) -> list[str]:
    """One INSERT per BATCH_ROWS rows, minus the rows of samples D1 holds from a later analysis."""
    lines: list[str] = []
    for chunk in _sized_chunks(rows):
        shas = list(dict.fromkeys(str(row[0]) for row in chunk))
        lines.append(f"INSERT OR REPLACE INTO {table} ({columns}) SELECT * FROM (VALUES")
        lines.append(",\n".join(_row(row) for row in chunk))
        lines.append(f") WHERE column1 NOT IN {_newer_in_d1(finished_by_sha, shas)};")
    return lines


# D1 rejects a statement over 100,000 bytes. A row runs to about 1 KB (values are
# capped at MAX_VALUE_CHARS, plus tags) and the guard repeats each sample's sha256
# and timestamp, so rows are batched by size as well as count, with room left for
# the guard and the statement around them.
MAX_STATEMENT_BYTES = 100_000
_ROW_BUDGET_BYTES = 70_000


def _sized_chunks(rows: Sequence[Sequence[Any]]) -> Iterator[Sequence[Sequence[Any]]]:
    """Up to BATCH_ROWS rows, cut early when their rendered size would pass the budget.

    The guard costs about 100 bytes per distinct sample, so 200 rows add at most
    20 KB to the 70 KB of rows: under the limit with the column list to spare.
    """
    start = 0
    size = 0
    for index, row in enumerate(rows):
        row_bytes = len(_row(row).encode("utf-8")) + 2
        if index > start and (index - start >= BATCH_ROWS or size + row_bytes > _ROW_BUDGET_BYTES):
            yield rows[start:index]
            start, size = index, 0
        size += row_bytes
    if start < len(rows):
        yield rows[start:]


def _replace_batches(
    sha256s: Sequence[str], table: str, finished_by_sha: dict[str, str | None]
) -> list[str]:
    """Drop what D1 holds for these samples, so the insert that follows is the whole set.

    The analyser's indicators for a sample can shrink -- its false-positive guards
    get stricter and its cleanup removes what they now reject. An upsert alone
    would keep the rejected values in D1 forever. Only samples whose indicators
    were actually read reach here (`collect_samples` skips one whose read failed),
    so a failed fetch cannot empty a sample; and a sample D1 holds from a later
    analysis is left alone (`_newer_in_d1`).
    """
    lines: list[str] = []
    for start in range(0, len(sha256s), BATCH_ROWS):
        chunk = sha256s[start : start + BATCH_ROWS]
        lines.append(
            f"DELETE FROM {table} WHERE sha256 IN ({', '.join(_sql_literal(s) for s in chunk)}) "
            f"AND sha256 NOT IN {_newer_in_d1(finished_by_sha, chunk)};"
        )
    return lines


def oldest_of(samples: Sequence[SampleAnalysis]) -> str | None:
    """The oldest `finished_at` read: where the next backfill chunk starts."""
    stamps = [s.finished_at for s in samples if s.finished_at]
    return min(stamps) if stamps else None


def high_water_of(samples: Sequence[SampleAnalysis], previous: str | None = None) -> str | None:
    """The newest `finished_at` consumed, so the next run reads only what is new."""
    stamps = [s.finished_at for s in samples if s.finished_at]
    if previous:
        stamps.append(previous)
    return max(stamps) if stamps else None


def render_sql(
    samples: Sequence[SampleAnalysis],
    *,
    exported_at: str | None = None,
    high_water: str | None = None,
    analyzer: str = REPORT_URL_TEMPLATE.split("/s/")[0],
    write_state: bool = True,
) -> str:
    """Statements only, no transaction: D1 runs a file as one batch.

    Every write is keyed on the sample, so re-running an export that already
    landed changes nothing: the analysis row is upserted, and the sample's
    indicators are replaced as a set (see `_replace_batches`), which is how a
    value the analyser has since dropped leaves D1. `sample_state` is written
    last and in the same batch, so the freshness the service reports cannot
    describe a push that failed. A backfill passes `write_state=False`: it reads
    older samples, and its high water would drag the hourly run's mark back.
    """
    stamp = exported_at or datetime.now(timezone.utc).isoformat()
    analysis_rows = [
        (
            s.sha256,
            s.md5,
            s.sha1,
            s.size_bytes,
            s.file_type,
            s.submitted_at,
            s.finished_at,
            s.verdict,
            s.verdict_score,
            s.family,
            s.family_confidence,
            json.dumps(list(s.attack_techniques), ensure_ascii=False) if s.attack_techniques else None,
            s.ioc_total,
            s.report_url,
            stamp,
        )
        for s in samples
    ]
    indicator_rows = [
        (
            i.sha256,
            i.indicator_type,
            i.value,
            i.confidence,
            i.integration,
            json.dumps(list(i.tags), ensure_ascii=False) if i.tags else None,
            i.first_seen_at,
            i.registrable_lc,
        )
        for s in samples
        for i in s.indicators
    ]
    lines = [
        f"-- sample side of the corpus: {len(analysis_rows)} sample(s), "
        f"{len(indicator_rows)} indicator(s); no file contents.",
    ]
    finished = {s.sha256: s.finished_at for s in samples}
    lines.extend(
        _guarded_insert_batches(analysis_rows, "sample_analysis", SAMPLE_ANALYSIS_COLUMNS, finished)
    )
    lines.extend(_replace_batches([s.sha256 for s in samples], "sample_indicators", finished))
    lines.extend(
        _guarded_insert_batches(
            indicator_rows, "sample_indicators", SAMPLE_INDICATOR_COLUMNS, finished
        )
    )
    if not write_state:
        return "\n".join(lines) + "\n"
    lines.append(
        "INSERT OR REPLACE INTO sample_state "
        "(id, exported_at, high_water, added_samples, added_indicators, analyzer) VALUES"
    )
    lines.append(
        _row((1, stamp, high_water, len(analysis_rows), len(indicator_rows), analyzer)) + ";"
    )
    return "\n".join(lines) + "\n"
