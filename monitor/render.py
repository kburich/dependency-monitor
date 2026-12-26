"""Render Markdown: the job summary, the delta comments, the open-findings page.

Real reports are large and highly repetitive: a single Go-based npm package
ships ~20 per-platform variants that each carry the same stdlib CVEs, so 58
distinct CVEs can expand to 1200+ findings. Rows are therefore grouped by
finding (not by package), sorted most urgent first so the rows the cap hides
are the least urgent ones, tables are capped, and comments are clipped to
GitHub's hard body limit so the `gh issue create` call can never 422. The
open-findings page is a committed file, not a comment, so it is not capped.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from .diff import Change, Delta
from .normalize import CATEGORY_URGENCY, STATUS_RANK, Finding

_STATUS_EMOJI = {"warn": "⚠️", "fail": "❌"}

#: Max grouped rows per table. Issue comments are tighter than job summaries.
MAX_ROWS_ISSUE = 40
MAX_ROWS_SUMMARY = 100

#: Packages listed inline in a grouped row before collapsing to "+N more".
MAX_PACKAGES_PER_ROW = 3

#: GitHub rejects issue bodies over 65536 characters.
GITHUB_BODY_LIMIT = 65536

_FULL_LIST_NOTE = ("_The full, ungrouped list is in the `delta.json` "
                   "workflow artifact._")


def _fmt_score(score: Optional[float]) -> str:
    # Scores arrive as float32 artifacts (5.300000190734863).
    return "—" if score is None else f"{score:.1f}"


def _cell(value) -> str:
    """Report-supplied text, made safe as a plain Markdown table cell.

    Titles and identifiers come from the vendor's finding database, so they
    can carry anything: a `|` adds phantom columns, a newline ends the row
    and with it the table, and a literal `<details>`/`</details>` opens or
    closes the HTML block the delta comment wraps its tables in.
    """
    text = " ".join(str(value).split())
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("|", "\\|")


def _code_cell(value) -> str:
    """Report-supplied text, made safe inside a `code span` table cell.

    A code span renders HTML literally, so entity-escaping would show the
    reader `&lt;` instead of `<`; angle brackets are substituted the way the
    backtick that would end the span early already is. GitHub does escape a
    tag inside a code span, so this is not about injection — it is that
    `_unclosed_details` counts tags on the raw string, and a purl carrying
    `</details>` makes an open block look closed. `_clip` would then leave
    the truncation notice hidden inside the collapsed block, the one failure
    it exists to prevent. The pipe is escaped because GitHub splits columns
    on it even inside code.
    """
    text = " ".join(str(value).split())
    for bad, safe in (("`", "'"), ("<", "‹"), (">", "›"), ("|", "\\|")):
        text = text.replace(bad, safe)
    return f"`{text}`"


def _packages_cell(purls: List[str],
                   max_packages: Optional[int] = MAX_PACKAGES_PER_ROW) -> str:
    """The affected packages, all of them when `max_packages` is None."""
    shown = [_code_cell(p) for p in purls[:max_packages]]
    extra = len(purls) - len(shown)
    if extra > 0:
        shown.append(f"+{extra} more")
    return "<br>".join(shown)


def _urgency_key(f: Finding, purls: List[str], with_status: bool = True,
                 count: Optional[int] = None) -> Tuple:
    """Order a table row for a human reader: most urgent first.

    This orders rows for display only. It is not identity (Finding.key) and
    not the dedup ranking in diff._rank, and it is not "severity", which
    names the critical/standard bucket and is constant within one table.

    Status leads within this key. rl-protect sets it once per package and
    category, from exploitation data as well as CVSS, so a fail can mean an
    actively exploited CVE that a higher base score elsewhere would not. The
    worsened table puts escalations ahead of this whole key; see
    _group_changes. Then the category, then the CVSS score, then the count,
    then how many packages the row covers. The finding id is a readable
    tiebreak; ties beyond it keep diff order, which is sorted.

    Unscored rows sort last among rows of the same status and category.
    coerce_score treats a missing score as unknown, not benign, and status
    and category have already placed the row, so this only orders it within
    that narrow range. Sorting unknown first would let a vendor data gap
    outrank a known 9.8. Only vulnerabilities carry a score; the other
    categories are unscored by design and compete only among themselves.
    """
    status = STATUS_RANK.get(f.status, 0) if with_status else 0
    score = f.score if f.score is not None else -1.0
    return (-status,
            CATEGORY_URGENCY.get(f.category, len(CATEGORY_URGENCY)),
            -score,
            -(f.count if count is None else count),
            -len(purls),
            f.finding_id)


def _group_findings(findings: List[Finding],
                    with_status: bool = True) -> List[Tuple[Finding, List[str]]]:
    """Collapse findings that are the same issue seen on several packages.

    Grouped on everything a row displays except the package, so a row never
    merges rows that would have read differently — and never splits rows
    that read the same, which is why the status leaves the key when the
    column is not rendered. Groups come back most urgent first; without a
    status column, status leaves the ordering too.
    """
    groups: Dict[Tuple, Tuple[Finding, List[str]]] = {}
    for f in findings:
        key = (f.category, f.finding_id, f.status if with_status else None,
               f.count, f.title)
        if key in groups:
            groups[key][1].append(f.purl)
        else:
            groups[key] = (f, [f.purl])
    rows = [(f, sorted(purls)) for f, purls in groups.values()]
    return sorted(rows, key=lambda r: _urgency_key(r[0], r[1], with_status))


def _group_changes(changes: List[Change]) -> List[Tuple[Change, List[str]]]:
    """Group like _group_findings, then order most urgent first.

    A warn-to-fail escalation outranks any count increase; after that the
    rows order like new findings, by the state they worsened to, with the
    size of the count increase standing in for the count.
    """
    groups: Dict[Tuple, Tuple[Change, List[str]]] = {}
    for c in changes:
        key = (c.after.category, c.after.finding_id, c.before.status,
               c.before.count, c.after.status, c.after.count)
        if key in groups:
            groups[key][1].append(c.after.purl)
        else:
            groups[key] = (c, [c.after.purl])
    rows = [(c, sorted(purls)) for c, purls in groups.values()]
    return sorted(rows, key=lambda r: (
        not r[0].escalated,
        *_urgency_key(r[0].after, r[1],
                      count=r[0].after.count - r[0].before.count)))


def _table(header: str, rows: List[str], total_groups: int,
           max_rows: Optional[int], total_findings: int) -> str:
    """Render the rows, then reconcile the two counts the reader can see.

    Headlines and the stats counters are package-level — one per (package,
    finding) pair, the same unit as `delta.json` and the action's count
    outputs — while a row here is one *distinct* finding across all the
    packages carrying it. On a real scan those differ by an order of
    magnitude (1218 against 58), so a table that just says "findings" leaves
    one comment stating two numbers that cannot be reconciled.
    """
    shown = rows[:max_rows]
    lead = ""
    if total_findings > total_groups:
        lead = (f"_{total_findings} findings across all affected packages, "
                f"grouped into {total_groups} distinct finding"
                f"{'s' if total_groups != 1 else ''} below._\n\n")
    out = lead + "\n".join([header] + shown)
    hidden = total_groups - len(shown)
    if hidden > 0:
        out += (f"\n\n_… and {hidden} more distinct finding"
                f"{'s' if hidden != 1 else ''} not shown._ {_FULL_LIST_NOTE}")
    return out


def _finding_table(findings: List[Finding],
                   max_rows: Optional[int] = MAX_ROWS_SUMMARY,
                   resolved: bool = False,
                   max_packages: Optional[int] = MAX_PACKAGES_PER_ROW) -> str:
    """One row per distinct finding. None lifts either cap.

    A resolved finding has no status any more — the one it carried is the
    reason it was reported, and a "❌ fail" beside a finding that just went
    away reads as if it were still failing — so resolved tables drop the
    column.
    """
    columns = ["Packages", "Category", "Finding"]
    if not resolved:
        columns.append("Status")
    columns += ["CVSS", "Details"]
    header = (f"| {' | '.join(columns)} |\n"
              f"|{'---|' * len(columns)}")
    groups = _group_findings(findings, with_status=not resolved)
    rows = []
    for f, purls in groups:
        cells = [_packages_cell(purls, max_packages), _cell(f.category),
                 _cell(f.finding_id)]
        if not resolved:
            cells.append(f"{_STATUS_EMOJI.get(f.status, '')} {_cell(f.status)}")
        cells += [_fmt_score(f.score), _cell(f.title)]
        rows.append(f"| {' | '.join(cells)} |")
    return _table(header, rows, len(groups), max_rows, len(findings))


def _change_table(changes: List[Change], max_rows: int = MAX_ROWS_SUMMARY) -> str:
    header = ("| Packages | Category | Finding | Change | Before → After |\n"
              "|---|---|---|---|---|")
    groups = _group_changes(changes)
    rows = []
    for c, purls in groups:
        what = "status escalated" if c.escalated else "count increased"
        if c.version_changed:
            what += " (version changed)"
        rows.append(
            f"| {_packages_cell(purls)} | {_cell(c.after.category)} | "
            f"{_cell(c.after.finding_id)} | {what} | "
            f"{_cell(c.before.status)}({_cell(c.before.count)}) → "
            f"{_cell(c.after.status)}({_cell(c.after.count)}) |"
        )
    return _table(header, rows, len(groups), max_rows, len(changes))


def _unclosed_details(text: str) -> int:
    """How many <details> blocks `text` leaves open."""
    return max(text.count("<details>") - text.count("</details>"), 0)


def _clip(body: str, limit: int = GITHUB_BODY_LIMIT) -> str:
    """Last-resort guard so an oversized body never fails the `gh` call."""
    if len(body) <= limit:
        return body
    notice = f"\n\n_Body truncated to fit GitHub's size limit._ {_FULL_LIST_NOTE}"
    closer = "\n\n</details>"
    budget = max(limit - len(notice), 0)

    def fits(keep: str) -> bool:
        return len(keep) + len(closer) * _unclosed_details(keep) <= budget

    # Largest prefix that still leaves room to reclose the <details> blocks
    # the cut leaves open — GitHub auto-closes them at the end of the
    # comment, which would render the notice hidden inside the collapsed
    # block. Searched rather than computed from the whole body's tag count:
    # that reserve can exceed the limit outright, which makes the slice
    # index negative so it trims from the tail and returns *more* than the
    # limit this guard exists to enforce.
    lo, hi = 0, len(body)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if fits(body[:mid]):
            lo = mid
        else:
            hi = mid - 1
    keep = body[:lo]

    # Prefer a clean line break, but not at the cost of the budget: cutting
    # away a trailing </details> costs a closer longer than the text removed.
    line_break = keep.rfind("\n")
    if line_break != -1 and fits(keep[:line_break]):
        keep = keep[:line_break]
    return keep + closer * _unclosed_details(keep) + notice


def render_summary(delta: Delta, manifest: str, first_run: bool = False,
                   open_findings_url: Optional[str] = None) -> str:
    """Markdown for the GitHub Actions job summary.

    The quota warning is not rendered here: it is measured by a later step in
    action.yml, after this summary has been written, and that step appends
    its own line to $GITHUB_STEP_SUMMARY.
    """
    head = f"Manifest: `{manifest}`"
    if open_findings_url:
        head += f" \u00b7 [open findings]({open_findings_url})"
    lines = ["# Dependency monitor", "", head, ""]

    if first_run:
        lines += [
            "🆕 **First run** — baseline recorded. Future runs alert only on "
            "*new* findings relative to this baseline.",
            "",
        ]

    if delta.is_empty and not first_run:
        lines += ["✅ **No changes** since the last scan.", ""]

    if delta.new_critical or delta.changed_critical:
        lines += ["## 🚨 New critical findings (malware / tampering)", ""]
        if delta.new_critical:
            lines += [_finding_table(delta.new_critical), ""]
        if delta.changed_critical:
            lines += [_change_table(delta.changed_critical), ""]

    if delta.new_standard:
        lines += ["## New findings", "", _finding_table(delta.new_standard), ""]

    if delta.changed_standard:
        lines += ["## Worsened findings", "", _change_table(delta.changed_standard), ""]

    if delta.resolved:
        lines += ["## Resolved since last scan", "",
                  _finding_table(delta.resolved, resolved=True), ""]

    counts = delta.to_dict()["counts"]
    lines += [
        "---",
        f"New: **{counts['new']}** · Worsened: **{counts['changed']}** · "
        f"Resolved: **{counts['resolved']}** · Critical alerts: **{counts['new_critical']}**",
        "",
    ]

    return "\n".join(lines)


def _delta_headline(new_count: int, changed_count: int,
                    resolved_count: int = 0) -> str:
    parts = []
    if new_count:
        parts.append(f"{new_count} new")
    if changed_count:
        parts.append(f"{changed_count} worsened")
    if resolved_count:
        parts.append(f"{resolved_count} resolved")
    return " · ".join(parts) or "no changes"


def render_issue_comment(delta: Delta, critical: bool,
                         manifest: str = "",
                         run_url: Optional[str] = None,
                         date: str = "",
                         open_findings_url: Optional[str] = None) -> str:
    """Markdown for a delta comment on the rolling issue.

    Doubles as the body the issue is created with: the body is written once,
    at creation, carrying that run's delta, and is never edited afterwards —
    every later delta, resolutions included, is a comment. The thread is an
    append-only changelog whose newest entry is the newest comment.

    The headline stays visible when the comment is collapsed; the tables sit
    inside a <details> block so a long thread scans like a changelog. Most
    email clients ignore <details>, so the notification email still shows the
    full delta expanded. The manifest lives in the headline because one
    rolling issue can cover several manifests, and the alert email must name
    which one this delta is about.
    """
    new, changed = delta.alerts(critical)
    resolved = (delta.resolved_critical if critical
                else delta.resolved_standard)
    label = "Malware/tampering" if critical else "Dependency findings"
    if critical and (new or changed):
        # The siren marks an active alert; a resolution-only delta is the
        # opposite of one.
        label = f"\U0001F6A8 {label}"

    head = (f"**{label}: "
            f"{_delta_headline(len(new), len(changed), len(resolved))}**")
    if manifest:
        head += f" \u00b7 `{manifest}`"
    if date:
        head += f" \u2014 {date}"
    if run_url:
        head += f" \u00b7 [workflow run]({run_url})"
    if open_findings_url:
        head += f" \u00b7 [open findings]({open_findings_url})"

    lines = [head, ""]
    lines += ["<details>", "<summary>Show the full delta</summary>", ""]
    if new:
        lines += ["### New findings", "",
                  _finding_table(new, MAX_ROWS_ISSUE), ""]
    if changed:
        lines += ["### Worsened findings", "",
                  _change_table(changed, MAX_ROWS_ISSUE), ""]
    if resolved:
        lines += ["### Resolved findings", "",
                  _finding_table(resolved, MAX_ROWS_ISSUE, resolved=True), ""]
    lines += ["</details>"]
    return _clip("\n".join(lines))


def render_open_findings(findings: List[Finding], manifest: str,
                         unchecked: Sequence[Tuple[str, str]] = ()) -> str:
    """Markdown for the open-findings page committed next to the baseline.

    Every finding and every affected package, uncapped: this is the one place
    a reader can see all of what is open. It carries no date, because it is
    compared and committed like the baseline, and a stamp would commit it
    after every scan. The input is sorted for the same reason: a group shows
    the score of its first finding, so report order must not pick it.

    `unchecked` packages come first: without them, "No open findings." would
    read as an all-clear for packages nobody looked at.
    """
    findings = sorted(findings, key=lambda f: (f.key, f.purl))
    critical = [f for f in findings if f.severity == "critical"]
    standard = [f for f in findings if f.severity == "standard"]

    lines = ["# Open findings", "", f"Manifest: `{manifest}`", "",
             "Findings open as of the latest scan. This page is updated "
             "automatically whenever they change.", ""]
    if unchecked:
        lines += ["## Not checked", "",
                  "The latest scan could not check these packages, so any "
                  "findings they have are missing from this page.", "",
                  "| Package | Reason |", "|---|---|",
                  *(f"| {_code_cell(purl)} | {_cell(reason)} |"
                    for purl, reason in unchecked), ""]
    for heading, bucket in (("Malware and tampering", critical),
                            ("Other findings", standard)):
        lines += [f"## {heading}", "",
                  _finding_table(bucket, max_rows=None, max_packages=None)
                  if bucket else "No open findings.", ""]
    return "\n".join(lines)


def issue_title(manifest: str, critical: bool) -> str:
    if critical:
        return f"🚨 Malware/tampering detected in dependencies ({manifest})"
    return f"New dependency findings from rl-protect ({manifest})"
