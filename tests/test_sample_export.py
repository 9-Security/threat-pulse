import json
import sqlite3
from pathlib import Path

import httpx

from soc_news_parser.sample_export import (
    AnalyzerClient,
    AnalyzerError,
    collect_samples,
    high_water_of,
    oldest_of,
    render_sql,
)

FEED = {
    "/api/feed/recent": [
        {
            "items": [
                {
                    "sha256": "A" * 64,
                    "job_id": "job-1",
                    "sample_id": "s-1",
                    "submitted_at": "2026-09-29T08:00:00+00:00",
                    "finished_at": "2026-09-29T08:04:00+00:00",
                    "file_type": "application/x-dosexec",
                    "size_bytes": 4096,
                },
                {
                    "sha256": "B" * 64,
                    "job_id": "job-2",
                    "sample_id": "s-2",
                    "submitted_at": "2026-09-28T08:00:00+00:00",
                    "finished_at": "2026-09-28T08:04:00+00:00",
                },
            ]
        },
        {"items": []},
    ]
}

IOCS = {
    "job-1": [
        # Defanged in the article style the news side also sees; the shared
        # normaliser has to produce the same value from both.
        {"ioc_type": "domain", "value": "Evil[.]Example[.]COM", "confidence": 84,
         "source_integration_id": "config_extractor", "tags": ["c2"],
         "first_seen_at": "2026-09-29T08:03:00+00:00"},
        # The same domain again from a weaker extraction: the strong row wins.
        {"ioc_type": "domain", "value": "evil.example.com", "confidence": 20,
         "source_integration_id": "strings_entropy", "tags": None,
         "first_seen_at": "2026-09-29T08:03:01+00:00"},
        {"ioc_type": "ip", "value": "45.33.32.156", "confidence": 76,
         "source_integration_id": "config_extractor", "first_seen_at": "2026-09-29T08:03:02+00:00"},
        # Both are refused at query time, so neither is worth holding: a private
        # address, and the documentation range a write-up uses as a stand-in.
        {"ioc_type": "ip", "value": "10.0.0.5", "confidence": 76,
         "source_integration_id": "strings_entropy", "first_seen_at": "2026-09-29T08:03:03+00:00"},
        {"ioc_type": "ip", "value": "203.0.113.9", "confidence": 76,
         "source_integration_id": "strings_entropy", "first_seen_at": "2026-09-29T08:03:07+00:00"},
        # `hash` is split by length so a caller's md5 meets the news side's name.
        {"ioc_type": "hash", "value": "d41d8cd98f00b204e9800998ecf8427e", "confidence": 60,
         "source_integration_id": "ioc_extract", "first_seen_at": "2026-09-29T08:03:04+00:00"},
        # An imphash is a hash to the analyser and not a lookup key here.
        {"ioc_type": "hash", "value": "abc123", "confidence": 10,
         "source_integration_id": "pe_meta", "first_seen_at": "2026-09-29T08:03:05+00:00"},
        {"ioc_type": "mutex", "value": "Global\\\\AgentTeslaMutex", "confidence": 76,
         "source_integration_id": "config_extractor", "first_seen_at": "2026-09-29T08:03:06+00:00"},
    ],
    "job-2": [],
}

SUMMARY = {
    "job-1": {
        "verdict_label": "malicious",
        "verdict_score": 91,
        "family": "AgentTesla",
        "family_confidence": 80,
        "ioc_total": 7,
    },
    "job-2": {"verdict_label": "suspicious", "verdict_score": 40, "ioc_total": 0},
}

SAMPLES = {
    "s-1": {"id": "s-1", "sha256": "A" * 64, "sha1": "1" * 40, "md5": "2" * 32,
            "size_bytes": 4096, "mime": "application/x-dosexec",
            "uploaded_at": "2026-09-29T08:00:00+00:00"},
    "s-2": {"id": "s-2", "sha256": "B" * 64, "sha1": None, "md5": None,
            "size_bytes": 10, "mime": "text/plain",
            "uploaded_at": "2026-09-28T08:00:00+00:00"},
}

ATTACK = {
    "job-1": {"techniques": [{"technique_id": "T1056.001"}, {"technique_id": "T1071.001"}]},
    "job-2": {"techniques": []},
}


def analyzer_client(
    *, fail_summary_for: set[str] = frozenset(), fail_sample_for: set[str] = frozenset()
) -> AnalyzerClient:
    pages = {key: list(value) for key, value in FEED.items()}
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        calls.append(path)
        if path == "/api/feed/recent":
            offset = int(request.url.params.get("offset", 0))
            queue = pages[path]
            page = queue[0] if offset == 0 else (queue[1] if len(queue) > 1 else {"items": []})
            return httpx.Response(200, json=page)
        if path.startswith("/api/samples/"):
            sample = path.rsplit("/", 1)[-1]
            if sample in fail_sample_for:
                return httpx.Response(500, json={"detail": "boom"})
            return httpx.Response(200, json=SAMPLES.get(sample, {}))
        job = path.split("/")[3]
        if path.endswith("/iocs"):
            return httpx.Response(200, json=IOCS.get(job, []))
        if path.endswith("/threat-intel-summary"):
            if job in fail_summary_for:
                return httpx.Response(500, json={"detail": "boom"})
            return httpx.Response(200, json=SUMMARY.get(job, {}))
        if path.endswith("/attack-summary"):
            return httpx.Response(200, json=ATTACK.get(job, {"techniques": []}))
        return httpx.Response(404, json={"detail": "not found"})

    client = AnalyzerClient(
        "http://analyzer.test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _: None,
    )
    client.calls = calls  # type: ignore[attr-defined]
    return client


def test_indicators_are_normalised_the_way_the_news_side_normalises_them() -> None:
    """A lookup that hits on one side and misses on the other is the failure to avoid."""
    with analyzer_client() as analyzer:
        samples = collect_samples(analyzer)

    first = next(s for s in samples if s.sha256.startswith("a"))
    values = {(i.indicator_type, i.value): i for i in first.indicators}
    assert ("domain", "evil.example.com") in values, "defanged and plain forms must fold together"
    assert values[("domain", "evil.example.com")].confidence == 84, "the stronger claim wins"
    assert values[("domain", "evil.example.com")].integration == "config_extractor"
    assert values[("domain", "evil.example.com")].registrable_lc == "example.com"
    assert ("md5", "d41d8cd98f00b204e9800998ecf8427e") in values, "`hash` is split by length"
    assert ("ip", "45.33.32.156") in values
    assert ("ip", "10.0.0.5") not in values, "a private address is refused at query time"
    assert ("ip", "203.0.113.9") not in values, "so is the documentation range"
    assert not any(t == "hash" for t, _ in values), "no value stays under the generic name"
    assert not any(v == "abc123" for _, v in values), "an imphash is not a lookup key"
    assert ("mutex", "Global\\\\AgentTeslaMutex") in values


def test_the_summary_travels_with_the_sample() -> None:
    with analyzer_client() as analyzer:
        samples = collect_samples(analyzer)

    first = next(s for s in samples if s.sha256.startswith("a"))
    assert (first.verdict, first.verdict_score) == ("malicious", 91)
    assert (first.family, first.family_confidence) == ("AgentTesla", 80)
    assert first.attack_techniques == ("T1056.001", "T1071.001")
    assert first.report_url == f"https://threatanalyzer.nine-security.com/s/{'a' * 64}"


def test_a_caller_can_arrive_by_md5_or_sha1() -> None:
    """The one lookup the news side can never answer, so it has to work here."""
    with analyzer_client() as analyzer:
        samples = collect_samples(analyzer)

    first = next(s for s in samples if s.sha256.startswith("a"))
    assert first.md5 == "2" * 32
    assert first.sha1 == "1" * 40
    sql = render_sql(samples)
    assert "'" + "2" * 32 + "'" in sql

    with analyzer_client(fail_sample_for={"s-1"}) as analyzer:
        degraded = collect_samples(analyzer)
        failures = list(analyzer.failures)
    still = next(s for s in degraded if s.sha256.startswith("a"))
    assert still.indicators and still.md5 is None, "one endpoint failing loses that field only"
    assert any("sample" in note for note in failures)


def test_a_failed_summary_still_exports_the_values() -> None:
    """The values are what a lookup needs; losing them over one endpoint is worse."""
    with analyzer_client(fail_summary_for={"job-1"}) as analyzer:
        samples = collect_samples(analyzer)
        failures = list(analyzer.failures)

    first = next(s for s in samples if s.sha256.startswith("a"))
    assert first.indicators, "indicators survive a failed summary"
    assert first.family is None and first.verdict_score is None
    assert any("summary" in note for note in failures), "and the failure is reported"


def test_the_high_water_mark_stops_a_run_at_what_it_already_has() -> None:
    with analyzer_client() as analyzer:
        samples = collect_samples(analyzer, stop_at="2026-09-28T08:04:00+00:00")

    assert [s.sha256[:1] for s in samples] == ["a"], "the older sample is already exported"
    assert high_water_of(samples) == "2026-09-29T08:04:00+00:00"
    assert high_water_of([], "2026-09-29T08:04:00+00:00") == "2026-09-29T08:04:00+00:00"


def test_a_first_pass_can_be_capped() -> None:
    with analyzer_client() as analyzer:
        assert len(collect_samples(analyzer, max_samples=1)) == 1


def test_the_sql_is_upserts_and_carries_the_freshness_in_the_same_batch() -> None:
    with analyzer_client() as analyzer:
        samples = collect_samples(analyzer)

    sql = render_sql(samples, exported_at="2026-09-30T02:00:00+00:00", high_water="2026-09-29T08:04:00+00:00")
    assert "INSERT OR REPLACE INTO sample_analysis" in sql
    assert "INSERT OR REPLACE INTO sample_indicators" in sql
    assert "INSERT OR REPLACE INTO sample_state" in sql
    deletes = [line for line in sql.splitlines() if line.startswith("DELETE")]
    assert len(deletes) == 1
    assert deletes[0].startswith(
        f"DELETE FROM sample_indicators WHERE sha256 IN ('{'a' * 64}', '{'b' * 64}') AND "
    ), "only the samples just read are replaced; a table is never emptied"
    assert sql.index("DELETE") < sql.index("INSERT OR REPLACE INTO sample_indicators")
    assert sql.index("sample_state") > sql.index("sample_indicators"), "freshness is written last"
    assert "'2026-09-29T08:04:00+00:00'" in sql
    assert json.dumps(["T1056.001", "T1071.001"]).replace('"', '"') in sql or "T1056.001" in sql
    assert "10.0.0.5" not in sql


def test_a_quote_in_a_value_cannot_break_the_batch() -> None:
    from soc_news_parser.sample_export import SampleAnalysis, SampleIndicator

    nasty = SampleIndicator(
        sha256="c" * 64,
        indicator_type="path",
        value="C:\\Users\\O'Brien\\run.exe",
        confidence=50,
        integration="strings_entropy",
        tags=(),
        first_seen_at="2026-09-29T08:00:00+00:00",
        registrable_lc=None,
    )
    sample = SampleAnalysis(
        sha256="c" * 64, md5=None, sha1=None, size_bytes=None, file_type=None,
        submitted_at=None, finished_at=None, verdict=None, verdict_score=None,
        family=None, family_confidence=None, attack_techniques=(), ioc_total=None,
        indicators=(nasty,),
    )
    assert "O''Brien" in render_sql([sample])


SCHEMA = Path(__file__).resolve().parents[1] / "deploy" / "d1" / "schema.sql"


def test_a_value_the_analyser_dropped_leaves_d1_on_the_next_export() -> None:
    """The analyser's guards get stricter and its cleanup removes old false positives.

    An upsert alone would keep those values in D1 for good; re-exporting a sample
    must leave exactly what the analyser now reports for it, and nothing else.
    """
    from dataclasses import replace

    with analyzer_client() as analyzer:
        samples = collect_samples(analyzer)
    db = sqlite3.connect(":memory:")
    db.executescript(SCHEMA.read_text(encoding="utf-8"))
    db.executescript(render_sql(samples))

    first = next(s for s in samples if s.sha256.startswith("a"))
    kept = tuple(i for i in first.indicators if i.indicator_type != "mutex")
    db.executescript(render_sql([replace(first, indicators=kept)]))

    rows = set(db.execute("SELECT indicator_type, value FROM sample_indicators WHERE sha256 = ?", (first.sha256,)))
    assert rows == {(i.indicator_type, i.value) for i in kept}
    assert ("mutex", "Global\\\\AgentTeslaMutex") not in rows

    # A failed read never reaches render_sql, so it cannot empty a sample.
    def unreadable(job_id: str) -> list[dict]:
        raise AnalyzerError(f"{job_id}: down")

    with analyzer_client() as analyzer:
        analyzer.indicators_of = unreadable  # type: ignore[method-assign]
        assert collect_samples(analyzer) == [], "a sample whose indicators failed is skipped"


def test_a_backfill_reads_older_samples_and_leaves_the_watermark_alone() -> None:
    """Re-reading the old corpus must not drag the hourly run's high water back."""
    with analyzer_client() as analyzer:
        older = collect_samples(analyzer, before="2026-09-29T08:03:59+00:00")

    assert [s.sha256[:1] for s in older] == ["b"], "only samples that finished before the mark"
    assert oldest_of(older) == "2026-09-28T08:04:00+00:00", "where the next chunk starts"
    sql = render_sql(older, write_state=False)
    assert "sample_state" not in sql
    assert f"DELETE FROM sample_indicators WHERE sha256 IN ('{'b' * 64}') AND " in sql

    # The boundary is inclusive: a sample sharing the previous chunk's oldest stamp
    # is read again rather than skipped.
    with analyzer_client() as analyzer:
        again = collect_samples(analyzer, before="2026-09-28T08:04:00+00:00")
    assert [s.sha256[:1] for s in again] == ["b"]
    with analyzer_client() as analyzer:
        assert collect_samples(analyzer, before="2026-09-28T08:03:59+00:00") == []
    assert oldest_of([]) is None


def _d1() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.executescript(SCHEMA.read_text(encoding="utf-8"))
    return db


def _indicator(sha: str, value: str) -> "SampleIndicator":
    from soc_news_parser.sample_export import SampleIndicator

    return SampleIndicator(
        sha256=sha, indicator_type="domain", value=value, confidence=50,
        integration="strings_entropy", tags=(), first_seen_at="2026-06-01T00:00:00Z",
        registrable_lc=value,
    )


def _analysis(sha: str, finished: str | None, verdict: str, *values: str) -> "SampleAnalysis":
    from soc_news_parser.sample_export import SampleAnalysis

    return SampleAnalysis(
        sha256=sha, md5=None, sha1=None, size_bytes=None, file_type=None,
        submitted_at=None, finished_at=finished, verdict=verdict, verdict_score=None,
        family=None, family_confidence=None, attack_techniques=(), ioc_total=None,
        indicators=tuple(_indicator(sha, v) for v in values),
    )


def test_an_older_analysis_never_replaces_a_newer_one_in_d1() -> None:
    """A backfill reaches a re-submitted file's old job after its new one has landed."""
    sha = "d" * 64
    db = _d1()
    db.executescript(render_sql([_analysis(sha, "2026-12-01T00:00:00Z", "malicious", "new.example")]))
    db.executescript(render_sql([_analysis(sha, "2026-06-01T00:00:00Z", "clean", "old.example")],
                                write_state=False))

    assert db.execute("SELECT finished_at, verdict FROM sample_analysis WHERE sha256 = ?",
                      (sha,)).fetchall() == [("2026-12-01T00:00:00Z", "malicious")]
    assert db.execute("SELECT value FROM sample_indicators WHERE sha256 = ?",
                      (sha,)).fetchall() == [("new.example",)]

    # The same or a later analysis still replaces the set.
    db.executescript(render_sql([_analysis(sha, "2026-12-01T00:00:00Z", "malicious", "kept.example")]))
    assert db.execute("SELECT value FROM sample_indicators WHERE sha256 = ?",
                      (sha,)).fetchall() == [("kept.example",)]
    # A sample with no stored analysis, or no finished_at, is written as before.
    other = "e" * 64
    db.executescript(render_sql([_analysis(other, None, "suspicious", "x.example")]))
    assert db.execute("SELECT value FROM sample_indicators WHERE sha256 = ?",
                      (other,)).fetchall() == [("x.example",)]


def test_a_resubmitted_file_contributes_only_its_newest_job() -> None:
    """The feed has a row per job; the older job's set must not be merged in."""
    feed = [
        {"sha256": "A" * 64, "job_id": "job-1", "finished_at": "2026-09-29T08:04:00+00:00"},
        {"sha256": "A" * 64, "job_id": "job-old", "finished_at": "2026-06-01T08:04:00+00:00"},
    ]
    read: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/feed/recent":
            offset = int(request.url.params.get("offset", 0))
            return httpx.Response(200, json={"items": feed if offset == 0 else []})
        read.append(path)
        if path.endswith("/iocs"):
            return httpx.Response(200, json=IOCS.get(path.split("/")[3], [
                {"ioc_type": "domain", "value": "old.example", "confidence": 50}]))
        return httpx.Response(200, json={})

    with AnalyzerClient("http://analyzer.test", client=httpx.Client(transport=httpx.MockTransport(handler)),
                        sleep=lambda _: None) as analyzer:
        samples = collect_samples(analyzer)

    assert [s.finished_at for s in samples] == ["2026-09-29T08:04:00+00:00"]
    assert not any("job-old" in path for path in read), "the older job is not even read"
    assert "old.example" not in {i.value for i in samples[0].indicators}


def test_an_iocs_answer_of_the_wrong_shape_skips_the_sample() -> None:
    """An empty set now deletes what D1 holds, so a non-list answer must not read as empty."""
    with analyzer_client() as analyzer:
        real = analyzer._get

        def shaped(path: str, params: dict | None = None):
            if path.endswith("/iocs"):
                return {"items": []}
            return real(path, params)

        analyzer._get = shaped  # type: ignore[method-assign]
        samples = collect_samples(analyzer)
        failures = list(analyzer.failures)

    assert samples == []
    assert len(failures) == 2 and all("expected a list" in note for note in failures)


def test_the_cursor_counts_feed_rows_and_only_an_empty_page_ends_the_feed() -> None:
    """A run keeps one job per file, so exported samples can stop short of rows consumed."""
    with analyzer_client() as analyzer:
        samples = collect_samples(analyzer, max_samples=1)
        assert len(samples) == 1 and not analyzer.exhausted, "a capped run did not reach the end"
        assert analyzer.oldest_consumed == "2026-09-29T08:04:00+00:00"
    with analyzer_client() as analyzer:
        collect_samples(analyzer)
        assert analyzer.exhausted, "the empty second page is the end of the feed"
        assert analyzer.oldest_consumed == "2026-09-28T08:04:00+00:00"


def test_a_feed_page_of_the_wrong_shape_is_an_error_not_the_end() -> None:
    import pytest

    with analyzer_client() as analyzer:
        analyzer._get = lambda path, params=None: {"items": None}  # type: ignore[method-assign]
        with pytest.raises(AnalyzerError, match="expected a list"):
            collect_samples(analyzer)


def test_every_statement_stays_under_the_d1_size_limit() -> None:
    """200 rows of long values plus the guard used to pass 100,000 bytes."""
    from soc_news_parser.sample_export import MAX_STATEMENT_BYTES

    samples = [
        _analysis(f"{n:064x}", "2026-12-01T00:00:00Z", "malicious", "x" * 330 + f"{n}.example")
        for n in range(200)
    ] + [_analysis("f" * 64, "2026-12-01T00:00:00Z", "malicious", *(f"{'u' * 4000}{n}.example" for n in range(60)))]
    sql = render_sql(samples)
    statements = [s for s in sql.split(";\n") if s.strip()]
    assert max(len(s.encode("utf-8")) for s in statements) < MAX_STATEMENT_BYTES
    db = _d1()
    db.executescript(sql)
    assert db.execute("SELECT count(*) FROM sample_indicators").fetchone() == (260,)


def test_a_transient_failure_is_retried_and_a_real_answer_is_not() -> None:
    """A six-hour backfill must survive a blip, and must not spin on a 404."""
    answers = {"/api/jobs/j/iocs": [httpx.ConnectError("reset"), httpx.Response(503), httpx.Response(200, json=[])],
               "/api/jobs/k/iocs": [httpx.Response(404, json={"detail": "not found"})]}
    calls: list[str] = []
    waits: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        answer = answers[request.url.path].pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    with AnalyzerClient("http://analyzer.test", client=httpx.Client(transport=httpx.MockTransport(handler)),
                        sleep=waits.append) as analyzer:
        assert analyzer.indicators_of("j") == []
        try:
            analyzer.indicators_of("k")
        except AnalyzerError:
            pass
        else:
            raise AssertionError("a 404 is an answer")

    assert calls.count("/api/jobs/j/iocs") == 3 and calls.count("/api/jobs/k/iocs") == 1
    assert [w for w in waits if w >= 2.0] == [2.0, 8.0]
