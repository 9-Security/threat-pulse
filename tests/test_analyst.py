from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path

from soc_news_parser.analyst import (
    BENIGN_BASIS_BRAND_APEX,
    BENIGN_BASIS_DOMAIN_BOUNDARY,
    BENIGN_BASIS_PUBLIC_RESOLVER,
    article_cvss,
    article_impacts,
    build_actions,
    build_brief,
    build_clusters,
    is_official_brand_host,
    is_short_parent_of_confirmed_host,
    is_unsafe_domain_boundary,
    load_previous_iocs,
    render_ioc_csv,
)
from soc_news_parser.evidence import build_manifest
from soc_news_parser.parser import ParsedArticle
from soc_news_parser.report import collect_report, render_markdown


def _article(
    title: str,
    body: str,
    *,
    url: str | None = None,
    source: str = "Microsoft Security",
    published_at: str = "2026-08-30T08:00:00+00:00",
) -> ParsedArticle:
    slug = title.lower().replace(" ", "-")[:40]
    return ParsedArticle(
        source=source,
        title=title,
        url=url or f"https://www.microsoft.com/en-us/security/blog/{slug}/",
        published_at=published_at,
        body=body,
        extraction_method="feed:content",
        body_characters=len(body),
        warnings=[],
    )


def test_cve_article_is_patch_first() -> None:
    manifest = build_manifest(
        _article(
            "CVE-2024-38063 remote code execution in Windows TCP/IP",
            "Microsoft released updates for CVE-2024-38063. CVSS score: 9.8",
        )
    )
    actions = build_actions(manifest)
    assert [item.action for item in actions] == ["patch"]
    assert actions[0].target == "CVE-2024-38063"
    assert actions[0].priority == "high"
    assert article_cvss(manifest) == 9.8
    assert "remote_code_execution" in {key for key, _ in article_impacts(manifest)}


def test_hash_only_article_is_hunt() -> None:
    actions = build_actions(
        build_manifest(
            _article(
                "Observed SHA-256 in a malware sample",
                "Indicators of Compromise\n"
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
            )
        )
    )
    assert [item.action for item in actions] == ["hunt"]
    assert actions[0].target_type == "sha256"


def test_ip_or_domain_is_block() -> None:
    actions = build_actions(
        build_manifest(
            _article(
                "C2 infrastructure observed",
                "The C2 server was observed contacting victims.\n"
                "Indicators of Compromise\n"
                "1.2.3.4\n",
            )
        )
    )
    assert [item.action for item in actions] == ["block"]
    assert actions[0].target == "1.2.3.4"
    assert "command_and_control" in {
        key
        for key, _ in article_impacts(
            build_manifest(
                _article(
                    "C2 infrastructure observed",
                    "The C2 server was observed contacting victims.\n"
                    "Indicators of Compromise\n"
                    "1.2.3.4\n",
                )
            )
        )
    }


def test_public_dns_stays_confirmed_but_is_hunt_not_block() -> None:
    manifest = build_manifest(
        _article(
            "C2 infrastructure observed",
            "The C2 server was observed contacting victims.\n"
            "Indicators of Compromise\n"
            "8.8.8.8\n"
            "dns.google\n",
        )
    )
    actions = build_actions(manifest)
    by_target = {item.target: item for item in actions}
    assert by_target["8.8.8.8"].action == "hunt"
    assert "不建議直接封鎖" in by_target["8.8.8.8"].reason
    assert by_target["dns.google"].action == "hunt"
    assert all(
        item.status == "confirmed"
        for item in manifest.evidence
        if item.normalized_value in {"8.8.8.8", "dns.google"}
    )
    brief = build_brief([manifest])
    assert brief.block_count == 0
    assert brief.hunt_count == 2


def test_official_brand_host_stays_confirmed_but_is_hunt_not_block() -> None:
    manifest = build_manifest(
        _article(
            "Fake Claude installer campaign",
            "Researchers listed the lure domains.\n"
            "Indicators of Compromise\n"
            "claude.ai\n"
            "code.claude.ai\n"
            "https://claude.ai/download\n"
            "claude.ai.download-app.us\n"
            "claude-desktop.gitlab.io\n",
        )
    )
    actions = build_actions(manifest)
    by_target = {item.target: item for item in actions}
    assert by_target["claude.ai"].action == "hunt"
    assert "不建議直接封鎖" in by_target["claude.ai"].reason
    assert by_target["code.claude.ai"].action == "hunt"
    assert by_target["https://claude.ai/download"].action == "hunt"
    assert by_target["claude.ai.download-app.us"].action == "block"
    assert by_target["claude-desktop.gitlab.io"].action == "block"
    assert all(
        item.status == "confirmed"
        for item in manifest.evidence
        if item.normalized_value
        in {
            "claude.ai",
            "code.claude.ai",
            "https://claude.ai/download",
            "claude.ai.download-app.us",
            "claude-desktop.gitlab.io",
        }
    )
    assert is_official_brand_host("domain", "claude.ai")
    # Mainstream services seen confirmed as `block` on the news side.
    for host in ("coleman.ns.cloudflare.com", "qq.com", "mail.ru", "gmx.com",
                 "mail.com", "auth.roblox.com", "telemetry.battle.net"):
        assert is_official_brand_host("domain", host), host
    assert not is_official_brand_host("domain", "gmail-com.mail-verify.example")
    assert not is_official_brand_host("domain", "xqq.com")
    assert is_official_brand_host("domain", "code.claude.ai")
    assert not is_official_brand_host("domain", "claude.ai.download-app.us")
    assert not is_official_brand_host("domain", "claude-desktop.gitlab.io")
    assert not is_official_brand_host("domain", "gitlab.io")
    assert not is_official_brand_host("domain", "github.io")
    assert not is_official_brand_host("domain", "it.com")


def test_short_parent_domain_is_hunt_when_child_is_confirmed() -> None:
    manifest = build_manifest(
        _article(
            "Fake Claude installer campaign",
            "Researchers listed the lure domains.\n"
            "Indicators of Compromise\n"
            "it.com\n"
            "downloading-api.it.com\n",
        )
    )
    actions = build_actions(manifest)
    by_target = {item.target: item for item in actions}
    assert by_target["it.com"].action == "hunt"
    assert "Public Suffix List" in by_target["it.com"].reason
    assert by_target["downloading-api.it.com"].action == "block"
    assert all(
        item.status == "confirmed"
        for item in manifest.evidence
        if item.normalized_value in {"it.com", "downloading-api.it.com"}
    )
    assert is_short_parent_of_confirmed_host(
        "it.com", {"it.com", "downloading-api.it.com"}
    )


def test_long_parent_domain_stays_blocked_with_its_subdomain() -> None:
    manifest = build_manifest(
        _article(
            "Fake Claude installer campaign",
            "Researchers listed the lure domains.\n"
            "Indicators of Compromise\n"
            "download-app.us\n"
            "claude.ai.download-app.us\n",
        )
    )
    actions = build_actions(manifest)
    by_target = {item.target: item for item in actions}
    assert by_target["download-app.us"].action == "block"
    assert by_target["claude.ai.download-app.us"].action == "block"
    assert not is_short_parent_of_confirmed_host(
        "download-app.us", {"download-app.us", "claude.ai.download-app.us"}
    )


def test_short_registrable_parent_alone_is_still_block() -> None:
    """A short apex is only held back when its own child is in the article.

    `abc.com` is registrable and nothing was seen beneath it, so there is
    nothing to hold it back for.
    """
    actions = build_actions(
        build_manifest(
            _article(
                "C2 infrastructure observed",
                "The C2 server was observed contacting victims.\n"
                "Indicators of Compromise\n"
                "abc.com\n",
            )
        )
    )
    assert [item.action for item in actions] == ["block"]
    assert actions[0].target == "abc.com"


def test_public_suffix_is_never_blocked_even_alone() -> None:
    """The boundary itself is hunt-only however it appears.

    `it.com` is a registry: a firewall rule on it reaches every unrelated
    tenant beneath it. Unlike the short-parent rule this needs no sibling in
    the article, because the hazard is the name itself, not the context.
    """
    actions = build_actions(
        build_manifest(
            _article(
                "C2 infrastructure observed",
                "The C2 server was observed contacting victims.\n"
                "Indicators of Compromise\n"
                "it.com\n",
            )
        )
    )
    assert [item.action for item in actions] == ["hunt"]
    assert "Public Suffix List" in actions[0].reason


def test_platform_suffixes_with_long_labels_are_not_blocked() -> None:
    """The cases the label-length heuristic could never reach.

    `github.io` and `duckdns.org` have left labels of six and seven
    characters, so a rule keyed on three or fewer let both through to the
    block list. Their subdomains stay blockable, which is the point: the
    tenant is not the registry.
    """
    actions = build_actions(
        build_manifest(
            _article(
                "Fake installer campaign",
                "Researchers listed the lure domains.\n"
                "Indicators of Compromise\n"
                "github.io\n"
                "duckdns.org\n"
                "m-doxa-geo.duckdns.org\n",
            )
        )
    )
    by_target = {item.target: item for item in actions}
    assert by_target["github.io"].action == "hunt"
    assert by_target["duckdns.org"].action == "hunt"
    assert by_target["m-doxa-geo.duckdns.org"].action == "block"


def test_topic_article_without_event_headline_stays_off_the_board() -> None:
    actions = build_actions(
        build_manifest(
            _article(
                "Windows security update guidance",
                "Microsoft has released security updates for supported versions.",
            )
        )
    )
    assert actions == []


def test_body_only_phishing_mention_is_not_an_observe_action() -> None:
    actions = build_actions(
        build_manifest(
            _article(
                "Brave browser adds email aliases to help users evade tracking",
                "The feature helps users reduce spam and phishing attacks "
                "that can follow data breaches.",
            )
        )
    )
    assert actions == []


def test_headline_phishing_campaign_is_observe() -> None:
    actions = build_actions(
        build_manifest(
            _article(
                "Phishing campaign targets payroll portals",
                "Researchers described a phishing campaign. No indicators were listed.",
            )
        )
    )
    assert [item.action for item in actions] == ["observe"]


def test_related_news_does_not_invent_rce_or_ransomware() -> None:
    manifest = build_manifest(
        _article(
            "Hasbro Data Breach Exposed Employee Personal Information",
            "The company is now disclosing a data breach of personal information.\n"
            "## Latest News\n"
            "In Other News: Log4j RCE Scare\n"
            "Related : ATF Confirms Cyber Incident After Ransomware Group Claims Attack\n",
        )
    )
    keys = {key for key, _ in article_impacts(manifest)}
    assert keys == {"data_breach"}
    assert [item.action for item in build_actions(manifest)] == ["monitor"]


def test_data_breach_without_iocs_is_monitor() -> None:
    actions = build_actions(
        build_manifest(
            _article(
                "Vendor discloses a data breach",
                "The company confirmed a data breach of personal information.",
            )
        )
    )
    assert [item.action for item in actions] == ["monitor"]


def test_each_cve_keeps_its_own_cvss_and_impact() -> None:
    actions = build_actions(
        build_manifest(
            _article(
                "Two WordPress flaws",
                "CVE-2024-1111 (CVSS score: 9.8) - An authentication bypass flaw "
                "in the dashboard plugin.\n"
                "CVE-2024-2222 (CVSS score: 10.0) - A remote code execution flaw "
                "in the payment plugin.\n",
            )
        )
    )
    by_cve = {item.target: item for item in actions}
    assert by_cve["CVE-2024-1111"].reason.startswith("CVSS 9.8")
    assert "驗證繞過" in by_cve["CVE-2024-1111"].reason
    assert "遠端程式碼執行" not in by_cve["CVE-2024-1111"].reason
    assert by_cve["CVE-2024-2222"].reason.startswith("CVSS 10")
    assert "遠端程式碼執行" in by_cve["CVE-2024-2222"].reason
    assert "驗證繞過" not in by_cve["CVE-2024-2222"].reason


def test_cve_impact_can_use_following_sentence_before_next_cve() -> None:
    actions = build_actions(
        build_manifest(
            _article(
                "GiveWP command execution",
                "CVE-2024-3333 (CVSS score: 10.0) - A vulnerability in GiveWP.\n"
                "The flaw turns into remote code execution when three ingredients line up.\n"
                "\n"
                "CVE-2024-4444 (CVSS score: 5.3) - An information leak with no takeover.\n",
            )
        )
    )
    by_cve = {item.target: item for item in actions}
    assert "遠端程式碼執行" in by_cve["CVE-2024-3333"].reason
    assert by_cve["CVE-2024-3333"].reason.startswith("CVSS 10")
    assert "遠端程式碼執行" not in by_cve["CVE-2024-4444"].reason
    assert by_cve["CVE-2024-4444"].reason.startswith("CVSS 5.3")


def test_duplicate_cve_across_articles_counts_once() -> None:
    brief = build_brief(
        [
            build_manifest(
                _article(
                    "Vendor advisory",
                    "CVE-2024-38063 is being exploited.",
                    url="https://www.microsoft.com/en-us/security/blog/one/",
                )
            ),
            build_manifest(
                _article(
                    "CISA catalog",
                    "CISA added CVE-2024-38063 to the catalog.",
                    url="https://www.cisa.gov/news-events/alerts/aa24-001",
                    source="CISA",
                )
            ),
        ]
    )
    assert brief.patch_count == 1
    assert [item.target for item in brief.actions if item.action == "patch"] == [
        "CVE-2024-38063",
        "CVE-2024-38063",
    ]


def test_clusters_omit_single_article_groups() -> None:
    singleton = build_clusters(
        [
            build_manifest(
                _article(
                    "Five flaws",
                    "CVE-2024-1111 and CVE-2024-2222 were patched.",
                )
            )
        ]
    )
    assert singleton == []


def test_same_cve_articles_form_one_cluster() -> None:
    manifests = [
        build_manifest(
            _article(
                "CVE-2024-38063 exploited",
                "CVE-2024-38063 is being exploited.",
                url="https://www.microsoft.com/en-us/security/blog/one/",
            )
        ),
        build_manifest(
            _article(
                "CVE-2024-38063 also covered",
                "CISA added CVE-2024-38063 to the catalog.",
                url="https://www.cisa.gov/news-events/alerts/aa24-001",
                source="CISA",
            )
        ),
    ]
    clusters = build_clusters(manifests)
    overlapping = [item for item in clusters if item.cves == ["CVE-2024-38063"]]
    assert len(overlapping) == 1
    assert overlapping[0].article_urls == [
        "https://www.microsoft.com/en-us/security/blog/one/",
        "https://www.cisa.gov/news-events/alerts/aa24-001",
    ]


def test_analyst_brief_counts_and_sort_order() -> None:
    manifests = [
        build_manifest(
            _article(
                "Background advisory",
                "General Windows security update guidance without indicators.",
                url="https://www.microsoft.com/en-us/security/blog/bg/",
            )
        ),
        build_manifest(
            _article(
                "CVE-2024-1234 remote code execution",
                "CVE-2024-1234 allows remote code execution.",
                url="https://www.microsoft.com/en-us/security/blog/cve/",
            )
        ),
    ]
    brief = build_brief(manifests)
    assert brief.patch_count == 1
    assert brief.monitor_count == 0
    assert [item.action for item in brief.actions] == ["patch"]
    assert brief.priority_line.startswith("今日優先：修補 CVE-2024-1234")
    assert brief.new_ioc_count is None


def test_previous_json_marks_only_new_iocs(tmp_path: Path) -> None:
    previous = {
        "articles": [
            {
                "evidence": [
                    {
                        "status": "confirmed",
                        "indicator_type": "cve",
                        "normalized_value": "CVE-2024-1111",
                    }
                ]
            }
        ]
    }
    path = tmp_path / "yesterday.json"
    path.write_text(json.dumps(previous), encoding="utf-8")
    previous_iocs = load_previous_iocs(str(path))
    brief = build_brief(
        [
            build_manifest(
                _article(
                    "Two CVEs",
                    "CVE-2024-1111 and CVE-2024-2222 were patched.",
                )
            )
        ],
        previous_iocs=previous_iocs,
    )
    by_cve = {item.target: item for item in brief.actions if item.action == "patch"}
    assert by_cve["CVE-2024-1111"].is_new is False
    assert by_cve["CVE-2024-2222"].is_new is True
    assert brief.new_ioc_count == 1
    assert brief.repeat_ioc_count == 1
    assert brief.gone_ioc_count == 0


def test_csv_is_one_confirmed_ioc_per_row() -> None:
    csv_text = render_ioc_csv(
        [
            build_manifest(
                _article(
                    "CVE-2024-1234 and hash",
                    "CVE-2024-1234 is patched.\n"
                    "Indicators of Compromise\n"
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
                )
            )
        ]
    )
    lines = [line for line in csv_text.splitlines() if line]
    assert lines[0].lstrip("﻿").startswith("action,priority,is_new,indicator_type")
    assert len(lines) == 3
    assert "CVE-2024-1234" in csv_text
    assert "b" * 64 in csv_text
    assert "patch" in csv_text
    assert "hunt" in csv_text


def test_reader_markdown_has_action_board() -> None:
    class SingleParser:
        def parse_feed(self, source: object, **_: object) -> list[ParsedArticle]:
            return [
                _article(
                    "CVE-2024-38063 remote code execution",
                    "Microsoft released updates for CVE-2024-38063. CVSS score: 9.8",
                    source=getattr(source, "name"),
                )
            ]

    generated = datetime(2026, 8, 30, 10, tzinfo=timezone.utc)
    report = collect_report(
        SingleParser(),  # type: ignore[arg-type]
        ["microsoft-security"],
        since=datetime(2026, 8, 29, 10, tzinfo=timezone.utc),
        until=generated,
        generated_at=generated,
    )
    markdown = render_markdown(report)
    assert "今日處置清單" in markdown
    assert "### 修補" in markdown
    assert "建議：修補" in markdown
    assert "今日優先：修補 CVE-2024-38063" in markdown
    assert report.analyst_brief.patch_count == 1
    assert report.subject.startswith("[SOC] 每日資安新聞 IoC 彙整報告 - 待修 1")
    assert "待封鎖 0" in report.subject


def test_short_registrable_parent_with_its_child_is_hunt() -> None:
    """The rule the PSL boundary does not cover, run through build_actions.

    `abc.com` is registrable, so `is_unsafe_domain_boundary` does not fire and
    the demotion has to come from the short-parent rule. This branch's only
    test used `it.com`, which became a public-suffix case and stopped reaching
    it at all.
    """
    manifest = build_manifest(
        _article(
            "Lure domains listed",
            "Researchers listed the lure domains.\n"
            "Indicators of Compromise\n"
            "abc.com\n"
            "api.abc.com\n",
        )
    )
    by_target = {item.target: item for item in build_actions(manifest)}

    assert not is_unsafe_domain_boundary("abc.com")
    assert by_target["abc.com"].action == "hunt"
    assert "父網域過寬" in by_target["abc.com"].reason
    assert by_target["abc.com"].benign_basis == BENIGN_BASIS_DOMAIN_BOUNDARY
    assert by_target["api.abc.com"].action == "block"
    assert by_target["api.abc.com"].benign_basis is None


def test_every_demotion_names_the_rule_that_caused_it() -> None:
    """A consumer must not have to substring-match a prose reason.

    The three benign bases were defined and then read by nothing, so the
    provenance they promised never reached the output.
    """
    manifest = build_manifest(
        _article(
            "Mixed indicators",
            "Researchers listed the infrastructure.\n"
            "Indicators of Compromise\n"
            "8.8.8.8\n"
            "accounts.google.com\n"
            "github.io\n",
        )
    )
    by_target = {item.target: item for item in build_actions(manifest)}

    assert by_target["8.8.8.8"].benign_basis == BENIGN_BASIS_PUBLIC_RESOLVER
    assert by_target["accounts.google.com"].benign_basis == BENIGN_BASIS_BRAND_APEX
    assert by_target["github.io"].benign_basis == BENIGN_BASIS_DOMAIN_BOUNDARY
    assert by_target["github.io"].action == "hunt"


def test_csv_opens_correctly_in_a_locale_that_guesses_cp950() -> None:
    """The reported failure was mojibake, not a corrupt file.

    A BOM-less UTF-8 CSV is read as CP950 by Excel on a zh-TW Windows, so every
    Chinese field renders as garbage. Reasons are Chinese, and so are TWCERT/CC
    and HKCERT article titles, which is why this is about the file rather than
    about which language the reasons are written in.

    Asserted at the reader's layer: a byte-level BOM check would pass on a file
    no tool could open.
    """
    csv_text = render_ioc_csv(
        [
            build_manifest(
                _article(
                    "C2 infrastructure observed",
                    "The C2 server was observed contacting victims.\n"
                    "Indicators of Compromise\n"
                    "8.8.8.8\n",
                )
            )
        ]
    )
    raw = csv_text.encode("utf-8")

    # What Excel needs in order not to guess.
    assert raw.startswith(b"\xef\xbb\xbf")

    # What a machine consumer gets: utf-8-sig strips the mark, so the first
    # header is a clean field name and the Chinese reason survives intact.
    rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
    assert rows, "no rows to check"
    assert "action" in rows[0], f"first header was mangled: {list(rows[0])[:1]}"
    assert any("不建議直接封鎖" in row["reason"] for row in rows)

    # And the failure mode itself: decoded as CP950 the Chinese is destroyed,
    # which is what the reader was seeing.
    assert "不建議直接封鎖" not in raw.decode("cp950", errors="replace")
