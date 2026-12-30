from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from typing import Callable
import time
from datetime import datetime
from pathlib import Path

from .evidence import build_manifest
from .parser import (
    NewsParser,
    ParseError,
    ParsedArticle,
    default_window,
    parse_utc,
    source_key_for_url,
)
from .analyst import load_previous_iocs, render_ioc_csv_from_actions
from .enrich import (
    NVD_BUDGET_SECONDS,
    EnrichmentReport,
    collect_cve_ids,
    default_fetcher,
    fetcher_for,
    disabled_report,
    enrich_cves,
)
from .backtest import read_values, run_backtest
from .backtest import render_markdown as render_backtest_markdown
from .export_d1 import export_report
from .site_export import build_document as build_site_document
from .site_export import ExportError
from .site_export import write_document as write_site_document
from .report import archived_before, collect_report, serialize_report
from .sample_export import (
    ANALYZER_BASE_URL,
    AnalyzerClient,
    AnalyzerError,
    collect_samples,
    high_water_of,
    oldest_of,
    render_sql as render_sample_sql,
)
from .feed_export import collect_feeds, summary_of as feed_summary_of
from .feed_export import render_sql as render_feed_sql
from .reanalyze import attach_provenance, reanalyze
from .snapshot import build_snapshot, refresh_tools, write_bundle
from .source_health import (
    DEFAULT_LOOKBACK_DAYS,
    missed_sources,
    render_alert,
    render_missed,
    render_summary,
    source_streaks,
)
from .resend import ResendClient, ResendError, build_report_email
from .schedule import (
    DEFAULT_CLOCK,
    DEFAULT_TIMEZONE,
    current_slot,
    find_previous_json,
    next_slot,
    report_paths,
    slot_window,
)
from .sources import SOURCES

DEFAULT_CACHE_DIR = ".cache/enrichment"


def _budget_seconds() -> float | None:
    """The enrichment time ceiling, overridable for a heavy backlog.

    Documented in the README beside NVD_API_KEY, so it has to be read the same
    way: it was a module constant while the prose implied an operator could set
    it, and putting it in the env file did nothing. `0` disables the ceiling for
    a run that is expected to be long and is being watched.
    """
    raw = os.environ.get("NVD_BUDGET_SECONDS", "").strip()
    if not raw:
        return NVD_BUDGET_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return NVD_BUDGET_SECONDS
    return None if value <= 0 else value


def _resolve_intel(
    args: argparse.Namespace, report_manifests: list, parser: object | None = None
) -> tuple[dict, object]:
    """Look up KEV/NVD for the day's CVEs. Never fatal: a failure just degrades."""
    if not getattr(args, "enrich", True):
        return {}, disabled_report()
    cve_ids = collect_cve_ids(report_manifests)
    if not cve_ids:
        # Enrichment ran; there was simply nothing to look up.
        return {}, EnrichmentReport(enabled=True)
    close: Callable[[], None] = lambda: None
    if parser is not None:
        fetch = fetcher_for(parser)
    else:
        fetch, close = default_fetcher()
    try:
        return enrich_cves(
            cve_ids,
            fetcher=fetch,
            cache_dir=getattr(args, "cache_dir", DEFAULT_CACHE_DIR),
            api_key=os.environ.get("NVD_API_KEY") or None,
            budget_seconds=_budget_seconds(),
        )
    finally:
        close()


def _arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="soc-news-parser",
        description="Parse security-news feeds with validated raw-HTML fallbacks.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    sources = subcommands.add_parser("sources", help="list configured sources")
    sources.set_defaults(command="sources")

    article = subcommands.add_parser("article", help="extract one article")
    article.add_argument("url")
    article.add_argument("--title", default="", help="expected article title")
    article.add_argument("--source", choices=sorted(SOURCES))

    audit = subcommands.add_parser(
        "audit", help="extract one article and emit an auditable IoC evidence manifest"
    )
    audit.add_argument("url")
    audit.add_argument("--title", required=True, help="expected article title")
    audit.add_argument("--source", choices=sorted(SOURCES))
    audit.add_argument("--published-at", help="ISO-8601 publication timestamp")
    audit.add_argument("--output", help="write JSON to this path")

    feed = subcommands.add_parser("feed", help="extract recent articles from one feed")
    feed.add_argument("source", choices=sorted(SOURCES))
    feed.add_argument("--hours", type=int, default=24)
    feed.add_argument("--now", help="ISO-8601 UTC window end; defaults to current time")
    feed.add_argument("--limit", type=int)
    feed.add_argument("--output", help="write JSON to this path")

    report = subcommands.add_parser(
        "report", help="collect sources and write auditable JSON and Markdown reports"
    )
    report.add_argument(
        "--source",
        action="append",
        choices=sorted(SOURCES),
        help="source to include; repeat as needed (defaults to all)",
    )
    report.add_argument("--hours", type=int, default=24)
    report.add_argument("--now", help="ISO-8601 UTC window end; defaults to current time")
    report.add_argument(
        "--generated-at",
        help="ISO-8601 generation timestamp for reproducible output",
    )
    report.add_argument("--json-output", required=True)
    report.add_argument("--markdown-output", required=True)
    report.add_argument(
        "--csv-output",
        help="optional confirmed IoC CSV for SIEM or block-list import",
    )
    report.add_argument(
        "--previous-json",
        help="yesterday's report JSON; marks new IoCs and adds a day-over-day delta",
    )
    report.add_argument(
        "--no-enrich",
        dest="enrich",
        action="store_false",
        help="skip CISA KEV and NVD lookups; CVSS then comes only from the article",
    )
    report.add_argument(
        "--cache-dir",
        default=DEFAULT_CACHE_DIR,
        help=f"CVE enrichment cache directory (default {DEFAULT_CACHE_DIR})",
    )

    send_report = subcommands.add_parser(
        "send-report", help="send a verified JSON/Markdown report pair using Resend"
    )
    send_report.add_argument("--json-report", required=True)
    send_report.add_argument("--markdown-report", required=True)
    send_report.add_argument(
        "--to",
        action="append",
        help="recipient; repeat as needed (defaults to comma-separated RESEND_TO)",
    )
    send_report.add_argument(
        "--from",
        dest="sender",
        help="verified sender (defaults to RESEND_FROM)",
    )
    send_report.add_argument(
        "--dry-run",
        action="store_true",
        help="validate and summarize without calling Resend",
    )

    deliver = subcommands.add_parser(
        "deliver",
        help="collect the last 24 hours and email the SOC report",
    )
    deliver.add_argument(
        "--source",
        action="append",
        choices=sorted(SOURCES),
        help="source to include; repeat as needed (defaults to all)",
    )
    deliver.add_argument("--hours", type=int, default=24)
    deliver.add_argument(
        "--at",
        default=DEFAULT_CLOCK,
        help="local send clock HH:MM (default 06:00)",
    )
    deliver.add_argument(
        "--timezone",
        default=DEFAULT_TIMEZONE,
        help="IANA timezone for --at (default Asia/Taipei)",
    )
    deliver.add_argument(
        "--now",
        help="ISO-8601 instant used to choose the most recent send slot",
    )
    deliver.add_argument(
        "--output-dir",
        default="reports",
        help="directory for dated report folders (default reports/)",
    )
    deliver.add_argument(
        "--previous-json",
        help="override yesterday's JSON; defaults to the previous dated folder",
    )
    deliver.add_argument(
        "--to",
        action="append",
        help="recipient; repeat as needed (defaults to comma-separated RESEND_TO)",
    )
    deliver.add_argument(
        "--from",
        dest="sender",
        help="verified sender (defaults to RESEND_FROM)",
    )
    deliver.add_argument(
        "--dry-run",
        action="store_true",
        help="write the report and validate email without calling Resend",
    )
    deliver.add_argument(
        "--no-enrich",
        dest="enrich",
        action="store_false",
        help="skip CISA KEV and NVD lookups; CVSS then comes only from the article",
    )
    deliver.add_argument(
        "--cache-dir",
        default=DEFAULT_CACHE_DIR,
        help=f"CVE enrichment cache directory (default {DEFAULT_CACHE_DIR})",
    )

    export_site = subcommands.add_parser(
        "export-site",
        help="write the public-safe IoC JSON read by the Malware Analyser website",
    )
    export_site.add_argument("--output", required=True)

    export_d1 = subcommands.add_parser(
        "export-d1",
        help="render a report JSON as SQL for the D1-backed IoC service",
    )
    export_d1.add_argument("--json-report", required=True)
    export_d1.add_argument(
        "--date", help="report date key; defaults to the report's own window end"
    )
    export_d1.add_argument("--output", help="write SQL here instead of stdout")
    export_d1.add_argument(
        "--corpus-state-from",
        help="report folder to compute the corpus_version from; written in the same batch",
    )

    export_samples = subcommands.add_parser(
        "export-samples",
        help="render the malware analyser's new samples as SQL for the same service",
    )
    export_samples.add_argument(
        "--analyzer-url",
        default=ANALYZER_BASE_URL,
        help=f"the analyser's API, read over the loopback (default {ANALYZER_BASE_URL})",
    )
    export_samples.add_argument(
        "--since",
        help="the last export's high water mark; without it every public sample is read",
    )
    export_samples.add_argument(
        "--max-samples", type=int, help="stop after this many samples, for a first pass"
    )
    export_samples.add_argument(
        "--before",
        help="backfill: read only samples that finished at or before this time, and leave "
        "sample_state alone; continue from the summary's `oldest` (deploy/backfill-samples.sh)",
    )
    export_samples.add_argument("--output", help="write SQL here instead of stdout")

    export_feeds = subcommands.add_parser(
        "export-feeds",
        help="render abuse.ch's ThreatFox and Feodo Tracker lists as SQL for the same service",
    )
    export_feeds.add_argument("--output", help="write SQL here instead of stdout")

    backtest = subcommands.add_parser(
        "backtest",
        help="measure a consumer's own observables and CVEs against the corpus",
    )
    backtest.add_argument(
        "--observables",
        help="file of observables, one per line; a CSV export works, first field taken",
    )
    backtest.add_argument("--cves", help="file of CVE ids, one per line")
    backtest.add_argument("--reports-dir", help="corpus root (default: reports/)")
    backtest.add_argument("--output", help="write the full JSON result here")
    backtest.add_argument("--markdown-output", help="write a readable summary here")

    source_health = subcommands.add_parser(
        "source-health",
        help="report sources that have failed on every run for consecutive days",
    )
    source_health.add_argument("--reports-dir", help="archive root (default: reports/)")
    source_health.add_argument(
        "--lookback",
        type=int,
        default=DEFAULT_LOOKBACK_DAYS,
        help="how many recent reports to read",
    )
    source_health.add_argument(
        "--alert-only",
        action="store_true",
        help="print a mail body only when a streak is due, nothing otherwise; "
        "always exits 0, so a caller can pipe it straight to an alert script",
    )
    source_health.add_argument(
        "--hostname", default="", help="named in the alert body, for a multi-host operator"
    )

    snapshot = subcommands.add_parser(
        "snapshot",
        help="build a self-contained corpus bundle a consumer can match against offline",
    )
    snapshot.add_argument("--output", required=True, help="directory to write the bundle into")
    snapshot.add_argument("--reports-dir", help="corpus root (default: reports/)")
    snapshot.add_argument(
        "--tools-only",
        action="store_true",
        help="keep the snapshot already in --output and replace only the validator, "
        "its README and its tests",
    )

    reanalysis = subcommands.add_parser(
        "reanalyze",
        help="rebuild a stored day's report from its saved article bodies, with the current parser",
    )
    reanalysis.add_argument(
        "--json-report", required=True, help="the stored daily-evidence.json to re-analyse"
    )
    reanalysis.add_argument(
        "--output-dir", required=True, help="directory for the rebuilt report; never the archive itself"
    )
    reanalysis.add_argument("--previous-json", help="the previous day's report, for new-IoC marking")
    reanalysis.add_argument(
        "--no-enrich",
        dest="enrich",
        action="store_false",
        help="skip KEV/NVD/EPSS lookups",
    )
    reanalysis.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR)

    schedule = subcommands.add_parser(
        "schedule",
        help="wait until the daily Taipei slot and deliver the SOC report",
    )
    schedule.add_argument("--hours", type=int, default=24)
    schedule.add_argument("--at", default=DEFAULT_CLOCK)
    schedule.add_argument("--timezone", default=DEFAULT_TIMEZONE)
    schedule.add_argument(
        "--no-enrich",
        dest="enrich",
        action="store_false",
        help="skip CISA KEV and NVD lookups; CVSS then comes only from the article",
    )
    schedule.add_argument(
        "--cache-dir",
        default=DEFAULT_CACHE_DIR,
        help=f"CVE enrichment cache directory (default {DEFAULT_CACHE_DIR})",
    )
    schedule.add_argument("--output-dir", default="reports")
    schedule.add_argument(
        "--to",
        action="append",
        help="recipient; repeat as needed (defaults to comma-separated RESEND_TO)",
    )
    schedule.add_argument("--from", dest="sender")
    schedule.add_argument(
        "--once",
        action="store_true",
        help="deliver the next slot once, then exit",
    )
    schedule.add_argument(
        "--dry-run",
        action="store_true",
        help="write and validate each slot without calling Resend",
    )
    mcp = subcommands.add_parser(
        "mcp",
        help="run the IoC MCP server (stdio or Streamable HTTP for external agents)",
    )
    mcp.add_argument(
        "--http",
        action="store_true",
        help="serve Streamable HTTP for external LLM / agent clients",
    )
    mcp.add_argument("--host", default="127.0.0.1")
    mcp.add_argument("--port", type=int, default=43124)
    mcp.add_argument("--path", default="/mcp")
    mcp.add_argument(
        "--token",
        help="Bearer token for HTTP mode (defaults to SOC_IOC_MCP_TOKEN)",
    )
    return parser.parse_args()


def _parse_env_line(line: str) -> tuple[str, str] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.startswith("export "):
        stripped = stripped[7:].strip()
    if "=" not in stripped:
        return None
    key, value = stripped.split("=", 1)
    key = key.strip()
    value = value.strip()
    if not key or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        return None
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        value = value[1:-1]
    else:
        value = re.split(r"\s+#", value, maxsplit=1)[0].rstrip()
    return key, value


def _load_workspace_env() -> None:
    env_path = Path.cwd() / ".env"
    if not env_path.is_file():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        parsed = _parse_env_line(line)
        if parsed and parsed[0] not in os.environ:
            os.environ[parsed[0]] = parsed[1]


def _atomic_write(path: str, content: str) -> str:
    destination = Path(path).expanduser().resolve()
    if not destination.parent.is_dir():
        raise OSError(f"output directory does not exist: {destination.parent}")
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            # The reader digest is taken over the in-memory string, so the bytes
            # on disk must keep its newlines exactly. Without this, Windows
            # writes CRLF and send-report rejects its own report pair.
            newline="\n",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            delete=False,
        ) as output:
            temporary = Path(output.name)
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
        return str(destination)
    finally:
        if temporary and temporary.exists():
            temporary.unlink()


def _write_report_pair(
    json_path: str, markdown_path: str, json_content: str, markdown_content: str
) -> tuple[str, str]:
    json_destination = Path(json_path).expanduser().resolve()
    markdown_destination = Path(markdown_path).expanduser().resolve()
    if json_destination == markdown_destination:
        raise ValueError("JSON and Markdown output paths must be different")

    staged: list[tuple[Path, Path]] = []
    completed: list[tuple[Path, Path | None]] = []
    try:
        for destination, content in (
            (json_destination, json_content),
            (markdown_destination, markdown_content),
        ):
            if not destination.parent.is_dir():
                raise OSError(f"output directory does not exist: {destination.parent}")
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                newline="\n",
                dir=destination.parent,
                prefix=f".{destination.name}.",
                delete=False,
            ) as output:
                temporary = Path(output.name)
                output.write(content)
                output.flush()
                os.fsync(output.fileno())
            staged.append((temporary, destination))
        for temporary, destination in staged:
            backup: Path | None = None
            if destination.exists():
                backup = destination.with_name(
                    f".{destination.name}.{os.getpid()}.bak"
                )
                os.replace(destination, backup)
            try:
                os.replace(temporary, destination)
            except OSError:
                if backup and backup.exists():
                    os.replace(backup, destination)
                raise
            completed.append((destination, backup))
        for _, backup in completed:
            if backup and backup.exists():
                backup.unlink()
        return str(json_destination), str(markdown_destination)
    except OSError:
        for destination, backup in reversed(completed):
            if backup and backup.exists():
                os.replace(backup, destination)
        raise
    finally:
        for temporary, _ in staged:
            if temporary.exists():
                temporary.unlink()
        for _, backup in completed:
            if backup and backup.exists():
                backup.unlink()


def _recipients(args: argparse.Namespace) -> list[str]:
    return getattr(args, "to", None) or [
        value.strip()
        for value in os.environ.get("RESEND_TO", "").split(",")
        if value.strip()
    ]


def _bcc(args: argparse.Namespace) -> list[str]:
    # An explicit --to is a one-off send (often a test); it should not copy the
    # standing BCC list.
    if getattr(args, "to", None):
        return []
    return [
        value.strip()
        for value in os.environ.get("RESEND_BCC", "").split(",")
        if value.strip()
    ]


def _sender(args: argparse.Namespace) -> str:
    return getattr(args, "sender", None) or os.environ.get("RESEND_FROM", "")


def _send_report_files(
    *,
    json_path: str,
    markdown_path: str,
    sender: str,
    recipients: list[str],
    dry_run: bool,
    bcc: list[str] | None = None,
) -> dict[str, object]:
    email = build_report_email(
        json_path=json_path,
        markdown_path=markdown_path,
        sender=sender,
        recipients=recipients,
        bcc=bcc,
    )
    if dry_run:
        return {
            "dry_run": True,
            "report_id": email.report_id,
            "subject": email.payload["subject"],
            "sender": email.payload["from"],
            "recipients": email.payload["to"],
            "bcc": email.payload.get("bcc", []),
            "attachment_count": len(email.payload["attachments"]),
            "idempotency_key": email.idempotency_key,
        }
    with ResendClient.from_environment() as resend:
        sent = resend.send(email)
    return {
        "dry_run": False,
        "email_id": sent.email_id,
        "report_id": sent.report_id,
        "idempotency_key": sent.idempotency_key,
    }


def _deliver(args: argparse.Namespace) -> dict[str, object]:
    if args.hours <= 0:
        raise ValueError("--hours must be greater than zero")
    now = parse_utc(args.now) if getattr(args, "now", None) else datetime.now().astimezone()
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    slot = current_slot(now, timezone_name=args.timezone, clock=args.at)
    since, until = slot_window(slot, args.hours)
    json_path, markdown_path, csv_path = report_paths(
        args.output_dir, slot, args.timezone
    )
    json_path.parent.mkdir(parents=True, exist_ok=True)
    previous_path = getattr(args, "previous_json", None) or find_previous_json(
        args.output_dir, slot, args.timezone
    )
    previous_iocs = load_previous_iocs(str(previous_path)) if previous_path else None
    late_since, collected_urls = archived_before(args.output_dir, since)
    with NewsParser() as news_parser:
        report = collect_report(
            news_parser,
            getattr(args, "source", None) or list(SOURCES),
            since=since,
            until=until,
            generated_at=until,
            previous_iocs=previous_iocs,
            enricher=lambda manifests: _resolve_intel(args, manifests, news_parser),
            late_since=late_since,
            collected_urls=collected_urls,
        )
    json_content, markdown_content = serialize_report(report)
    json_output, markdown_output = _write_report_pair(
        str(json_path),
        str(markdown_path),
        json_content,
        markdown_content,
    )
    csv_output = _atomic_write(
        str(csv_path), render_ioc_csv_from_actions(report.analyst_brief.actions)
    )
    sent = _send_report_files(
        json_path=json_output,
        markdown_path=markdown_output,
        sender=_sender(args),
        recipients=_recipients(args),
        bcc=_bcc(args),
        dry_run=bool(getattr(args, "dry_run", False)),
    )
    return {
        "slot": slot.isoformat(),
        "window_start": since.isoformat(),
        "window_end": until.isoformat(),
        "timezone": args.timezone,
        "subject": report.subject,
        "article_count": report.article_count,
        "confirmed_ioc_count": report.confirmed_ioc_count,
        "patch_count": report.analyst_brief.patch_count,
        "block_count": report.analyst_brief.block_count,
        "hunt_count": report.analyst_brief.hunt_count,
        "new_ioc_count": report.analyst_brief.new_ioc_count,
        "previous_json": str(previous_path) if previous_path else None,
        "late_since": late_since.isoformat() if late_since else None,
        "late_article_count": sum(stat.late for stat in report.source_stats),
        "json_output": json_output,
        "markdown_output": markdown_output,
        "csv_output": csv_output,
        **sent,
    }


def _sleep_until(target: datetime, sleeper: object = time.sleep) -> None:
    while True:
        remaining = (target.astimezone() - datetime.now().astimezone()).total_seconds()
        if remaining <= 0:
            return
        sleeper(min(remaining, 30))  # type: ignore[operator]


def _schedule(args: argparse.Namespace) -> None:
    while True:
        now = datetime.now().astimezone()
        target = next_slot(now, timezone_name=args.timezone, clock=args.at)
        print(
            json.dumps(
                {
                    "waiting_until": target.isoformat(),
                    "timezone": args.timezone,
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        _sleep_until(target)
        args.now = target.isoformat()
        try:
            result = _deliver(args)
            print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
        except (ParseError, ResendError, ValueError, OSError) as error:
            print(
                json.dumps(
                    {"error": str(error), "slot": target.isoformat()},
                    ensure_ascii=False,
                ),
                flush=True,
            )
            if args.once:
                raise
        if args.once:
            return


def main() -> None:
    args = _arguments()
    _load_workspace_env()
    if args.command == "sources":
        print(
            json.dumps(
                {
                    key: {"name": source.name, "feed_url": source.feed_url}
                    for key, source in SOURCES.items()
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return
    if args.command == "backtest":
        if not args.observables and not args.cves:
            print("error: give --observables, --cves, or both", file=sys.stderr)
            raise SystemExit(2)
        try:
            result = run_backtest(
                observables=read_values(args.observables) if args.observables else None,
                cves=read_values(args.cves) if args.cves else None,
                reports_dir=args.reports_dir,
            )
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1) from error
        summary = render_backtest_markdown(result)
        if args.output:
            _atomic_write(args.output, json.dumps(result, ensure_ascii=False, indent=2))
        if args.markdown_output:
            _atomic_write(args.markdown_output, summary)
        print(summary)
        return

    if args.command == "reanalyze":
        source = Path(args.json_report)
        out = Path(args.output_dir)
        if out.resolve() == source.resolve().parent:
            # Writing beside the input would overwrite the only copy being
            # re-analysed before anyone has compared the two.
            print("error: --output-dir must not be the stored report's own folder", file=sys.stderr)
            raise SystemExit(2)
        try:
            payload = json.loads(source.read_text(encoding="utf-8"))
            previous = load_previous_iocs(args.previous_json) if args.previous_json else None
            result = reanalyze(
                payload,
                source_path=source,
                previous_iocs=previous,
                enricher=lambda manifests: _resolve_intel(args, manifests),
            )
        except (OSError, ValueError, json.JSONDecodeError) as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1) from error
        out.mkdir(parents=True, exist_ok=True)
        json_content, markdown_content = serialize_report(result.report)
        json_content = attach_provenance(json_content, result.provenance)
        json_output, markdown_output = _write_report_pair(
            str(out / "daily-evidence.json"),
            str(out / "daily-report.md"),
            json_content,
            markdown_content,
        )
        csv_output = _atomic_write(
            str(out / "iocs.csv"),
            render_ioc_csv_from_actions(result.report.analyst_brief.actions),
        )
        rebuilt = result.report
        print(
            json.dumps(
                {
                    "report_id": rebuilt.report_id,
                    "window_start": rebuilt.window_start,
                    "window_end": rebuilt.window_end,
                    "collected_article_count": rebuilt.collected_article_count,
                    "article_count": rebuilt.article_count,
                    "excluded_article_count": rebuilt.excluded_article_count,
                    "confirmed_ioc_count": rebuilt.confirmed_ioc_count,
                    "patch_count": rebuilt.analyst_brief.patch_count,
                    "block_count": rebuilt.analyst_brief.block_count,
                    "hunt_count": rebuilt.analyst_brief.hunt_count,
                    "original": result.provenance["original"],
                    "stored_articles_with_body": result.provenance["stored_articles_with_body"],
                    "unknown_sources_skipped": result.provenance["unknown_sources_skipped"],
                    "json_output": json_output,
                    "markdown_output": markdown_output,
                    "csv_output": csv_output,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return

    if args.command == "snapshot":
        try:
            if args.tools_only:
                built = refresh_tools(args.output)
            else:
                built = write_bundle(args.output, args.reports_dir)
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1) from error
        corpus = built["corpus"]
        if args.tools_only:
            print(f"tools refreshed beside unchanged corpus_version {built['corpus_version']} -> {args.output}")
            return
        print(
            f"corpus_version {built['corpus_version']}: {corpus['days']} days "
            f"({corpus['first_date']} to {corpus['last_date']}), "
            f"{corpus['confirmed_values']} confirmed, {corpus['excluded_values']} excluded, "
            f"{corpus['cve_records']} CVE records -> {args.output}"
        )
        return

    if args.command == "source-health":
        try:
            streaks = source_streaks(args.reports_dir, lookback=max(1, args.lookback))
            missed = missed_sources(args.reports_dir, lookback=max(1, args.lookback))
        except OSError as error:
            # Never fatal. This runs at the end of a run that already delivered,
            # and an unreadable archive must not turn a delivered day into a
            # failed unit -- which would fire the failure alert for the wrong
            # reason and bury the one this exists to send.
            print(f"source-health: could not read the archive: {error}", file=sys.stderr)
            return
        if args.alert_only:
            bodies = [
                render_alert(streaks, hostname=args.hostname),
                render_missed(missed, hostname=args.hostname),
            ]
            body = "\n\n".join(part for part in bodies if part)
            if body:
                print(body)
            return
        print(render_summary(streaks))
        for item in missed:
            print(
                f"  {item.key}: answered, but its newest entry ({item.newest_entry_at}) "
                f"is newer than anything collected from it ({item.last_collected_at or 'none'})"
            )
        for item in streaks:
            mark = " (reporting)" if item.should_notify else ""
            print(f"  {item.key}: {item.days} consecutive, since {item.since}{mark}")
            print(f"    {item.last_error or '(no message recorded)'}")
        return

    if args.command == "export-site":
        try:
            document = build_site_document()
        except ExportError as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1) from error
        path = write_site_document(document, args.output)
        print(f"{path}: {document['indicator_count']} indicators {document['counts']}")
        return
    if args.command == "export-d1":
        try:
            sql = export_report(
                args.json_report,
                report_date=args.date,
                corpus_state_from=args.corpus_state_from,
            )
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1) from error
        if args.output:
            print(_atomic_write(args.output, sql))
        else:
            sys.stdout.write(sql)
        return
    if args.command == "export-feeds":
        # The analyser's key comes from ANALYZER_API_KEY in the environment, never an
        # argument: an argument is visible to every process on the host. abuse.ch is
        # read through the analyser, which holds the only abuse.ch key.
        results = collect_feeds()
        sql = render_feed_sql(results)
        path = _atomic_write(args.output, sql) if args.output else None
        if path is None:
            sys.stdout.write(sql)
        summary = feed_summary_of(results) | {"sql_output": path}
        print(json.dumps(summary, ensure_ascii=False, indent=2), file=sys.stderr)
        # Every source failing is a failed run; one failing is recorded in
        # feed_state and the other's rows still land.
        if not summary["any_ok"]:
            raise SystemExit(1)
        return
    if args.command == "export-samples":
        try:
            with AnalyzerClient(args.analyzer_url) as analyzer:
                samples = collect_samples(
                    analyzer,
                    stop_at=args.since,
                    max_samples=args.max_samples,
                    before=args.before,
                )
                failures = list(analyzer.failures)
                oldest_consumed = analyzer.oldest_consumed or oldest_of(samples)
                exhausted = analyzer.exhausted
        except AnalyzerError as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1) from error
        sql = render_sample_sql(
            samples,
            high_water=high_water_of(samples, args.since),
            write_state=not args.before,
        )
        if args.output:
            path = _atomic_write(args.output, sql)
        else:
            sys.stdout.write(sql)
            path = None
        # Printed for the journal: a run that read nothing is the normal quiet
        # case, and a run that read nothing *because every fetch failed* is not.
        summary = {
            "samples": len(samples),
            "indicators": sum(len(s.indicators) for s in samples),
            "high_water": high_water_of(samples, args.since),
            # Where a backfill continues from, and whether the feed ran out: both
            # count feed rows consumed, not samples exported (see AnalyzerClient).
            "oldest": oldest_consumed,
            "exhausted": exhausted,
            "failures": failures,
            "sql_output": path,
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2), file=sys.stderr)
        return
    if args.command == "send-report":
        try:
            result = _send_report_files(
                json_path=args.json_report,
                markdown_path=args.markdown_report,
                sender=_sender(args),
                recipients=_recipients(args),
                bcc=_bcc(args),
                dry_run=args.dry_run,
            )
        except ResendError as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1) from error
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.command == "deliver":
        try:
            result = _deliver(args)
        except (ParseError, ResendError, ValueError, OSError) as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1) from error
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.command == "schedule":
        try:
            _schedule(args)
        except (ParseError, ResendError, ValueError, OSError, KeyboardInterrupt) as error:
            if isinstance(error, KeyboardInterrupt):
                raise SystemExit(130) from error
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1) from error
        return
    if args.command == "mcp":
        from .mcp_server import main as run_mcp

        run_mcp(args)
        return

    try:
        with NewsParser() as news_parser:
            if args.command == "report":
                if args.hours <= 0:
                    raise ValueError("--hours must be greater than zero")
                now = parse_utc(args.now) if args.now else None
                since, until = default_window(args.hours, now)
                generated_at = (
                    parse_utc(args.generated_at) if args.generated_at else None
                )
                previous_iocs = (
                    load_previous_iocs(args.previous_json)
                    if args.previous_json
                    else None
                )
                report = collect_report(
                    news_parser,
                    args.source or list(SOURCES),
                    since=since,
                    until=until,
                    generated_at=generated_at,
                    previous_iocs=previous_iocs,
                    enricher=lambda manifests: _resolve_intel(args, manifests, news_parser),
                )
                json_content, markdown_content = serialize_report(report)
                json_output, markdown_output = _write_report_pair(
                    args.json_output,
                    args.markdown_output,
                    json_content,
                    markdown_content,
                )
                csv_output = None
                if args.csv_output:
                    csv_output = _atomic_write(
                        args.csv_output,
                        render_ioc_csv_from_actions(report.analyst_brief.actions),
                    )
                print(
                    json.dumps(
                        {
                            "subject": report.subject,
                            "report_id": report.report_id,
                            "sources_checked": len(report.sources_checked),
                            "collected_article_count": report.collected_article_count,
                            "article_count": report.article_count,
                            "excluded_article_count": report.excluded_article_count,
                            "confirmed_ioc_count": report.confirmed_ioc_count,
                            "confirmed_filename_count": report.confirmed_filename_count,
                            "confirmed_claim_count": report.confirmed_claim_count,
                            "active_source_count": report.active_source_count,
                            "patch_count": report.analyst_brief.patch_count,
                            "block_count": report.analyst_brief.block_count,
                            "hunt_count": report.analyst_brief.hunt_count,
                            "new_ioc_count": report.analyst_brief.new_ioc_count,
                            "source_failures": len(report.source_failures),
                            "source_warnings": len(report.source_warnings),
                            "json_output": json_output,
                            "markdown_output": markdown_output,
                            "csv_output": csv_output,
                        },
                        ensure_ascii=False,
                        indent=2,
                    )
                )
                return
            if args.command in {"article", "audit"}:
                source_key = args.source or source_key_for_url(args.url)
                source = SOURCES[source_key] if source_key else None
                selectors = source.article_selectors if source else ()
                allowed_hosts = source.article_hosts if source else ()
                body, method, warnings = news_parser.extract_html(
                    args.url,
                    expected_title=args.title,
                    selectors=selectors,
                    allowed_hosts=allowed_hosts,
                    min_body_characters=(
                        source.min_body_characters if source else 500
                    ),
                    exclude_selectors=(
                        source.exclude_selectors if source else ()
                    ),
                )
                if args.command == "audit":
                    article_source = source.name if source else "Unknown"
                    published = (
                        parse_utc(args.published_at).isoformat()
                        if args.published_at
                        else None
                    )
                    parsed_article = ParsedArticle(
                        source=article_source,
                        title=args.title,
                        url=args.url,
                        published_at=published,
                        body=body,
                        extraction_method=method,
                        body_characters=len(body),
                        warnings=warnings,
                        publisher_hosts=source.article_hosts if source else (),
                    )
                    result = build_manifest(parsed_article).to_dict()
                else:
                    result = {
                        "url": args.url,
                        "body": body,
                        "extraction_method": method,
                        "body_characters": len(body),
                        "warnings": warnings,
                    }
            else:
                if args.hours <= 0:
                    raise ValueError("--hours must be greater than zero")
                now: datetime | None = parse_utc(args.now) if args.now else None
                since, until = default_window(args.hours, now)
                result = [
                    article.to_dict()
                    for article in news_parser.parse_feed(
                        SOURCES[args.source],
                        since=since,
                        until=until,
                        limit=args.limit,
                    )
                ]
    except (ParseError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1) from error

    rendered = json.dumps(result, ensure_ascii=False, indent=2)
    if getattr(args, "output", None):
        _atomic_write(args.output, rendered + "\n")
    else:
        print(rendered)
