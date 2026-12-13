"""Markdown report generator for crontab audits.

Commands shown here are already secret-redacted by the checker.
"""


def _cell(text):
    return str(text if text is not None else "").replace("|", "\\|")


def to_markdown(audit):
    lines = []
    lines.append("# Crontab Security Audit — %s" % audit.get("name", ""))
    lines.append("")
    lines.append("**Score:** %s/100 (grade %s)"
                 % (audit.get("score"), audit.get("grade")))
    if audit.get("demo_label"):
        lines.append("**Demo crontab:** %s" % audit["demo_label"])
    lines.append("**Format:** %s" % (
        "system crontab / cron.d (user column)" if audit.get("system")
        else "user crontab"))
    stats = audit.get("stats") or {}
    lines.append("**Lines:** %s total, %s job(s), %s comment(s), "
                 "%s environment variable(s), %s invalid"
                 % (stats.get("total_lines", 0), stats.get("jobs", 0),
                    stats.get("comments", 0), stats.get("env_vars", 0),
                    stats.get("invalid", 0)))
    counts = audit.get("counts", {})
    parts = ["%s: %d" % (sev, counts.get(sev, 0))
             for sev in ("critical", "high", "medium", "low", "info")
             if counts.get(sev, 0)]
    lines.append("**Findings:** " + (", ".join(parts) if parts else "none"))
    lines.append("")

    env = audit.get("env") or {}
    if env:
        lines.append("## Environment variables")
        lines.append("")
        lines.append("| Variable | Value |")
        lines.append("| --- | --- |")
        for key in sorted(env):
            lines.append("| %s | %s |" % (_cell(key), _cell(env[key])))
        lines.append("")

    jobs = audit.get("jobs") or []
    lines.append("## Jobs (%d)" % len(jobs))
    lines.append("")
    if jobs:
        lines.append("| Line | Schedule | When | User | Command |")
        lines.append("| --- | --- | --- | --- | --- |")
        for job in jobs:
            lines.append("| %s | `%s` | %s | %s | `%s` |" % (
                job.get("line"), _cell(job.get("schedule")),
                _cell(job.get("description")),
                _cell(job.get("user") or "—"),
                _cell(job.get("command"))))
    else:
        lines.append("No jobs found.")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not audit.get("findings"):
        lines.append("No problems found — this crontab follows good "
                     "practice.")
    for f in audit.get("findings", []):
        where = " (line %s)" % f["line"] if f.get("line") else ""
        lines.append("### [%s] %s%s"
                     % (f["severity"].upper(), f["title"], where))
        lines.append("")
        lines.append(f["detail"])
        lines.append("")
        lines.append("**Fix:** %s" % f["fix"])
        lines.append("")
    lines.append("---")
    lines.append("Generated offline by Crontab Security Auditor. "
                 "No cron job was executed. BY: KADIM Mohamed")
    return "\n".join(lines)
