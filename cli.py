"""Crontab Security Auditor — command-line interface.

Audits crontab text from a file, stdin, or a built-in demo. Defensive
only: audit systems you own or have permission to test. No cron job
is ever executed, installed, or modified.
"""

import argparse
import os
import sys

import db as dbmod
from checker import audit_crontab
from demo_data import DEMO_CRONTABS, run_demo
from report import to_markdown

DEFAULT_DB = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "crontab_audits.db"
)


def print_result(result):
    print("Crontab: %s" % result["name"])
    print("Score:   %d/100 (grade %s)" % (result["score"], result["grade"]))
    stats = result.get("stats", {})
    print("Jobs:    %d (of %d lines)" % (stats.get("jobs", 0),
                                         stats.get("total_lines", 0)))
    counts = result.get("counts", {})
    if counts:
        print("Findings: " + ", ".join(
            "%s: %d" % (sev, counts.get(sev, 0))
            for sev in ("critical", "high", "medium", "low", "info")
            if counts.get(sev, 0)))
    else:
        print("Findings: none")
    for job in result.get("jobs", []):
        print("  line %-3d %-14s %-28s %s%s" % (
            job["line"], job["schedule"], job["description"],
            (job["user"] + " ") if job.get("user") else "",
            job["command"]))
    for f in result["findings"]:
        where = " (line %s)" % f["line"] if f.get("line") else ""
        print("\n[%s] %s%s" % (f["severity"].upper(), f["title"], where))
        print("  %s" % f["detail"])
        print("  Fix: %s" % f["fix"])


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit crontab text offline (systems you own or "
                    "have permission to test only). Jobs are never "
                    "executed.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--demo", choices=sorted(DEMO_CRONTABS),
                       help="audit a built-in demo crontab")
    group.add_argument("--file", help="crontab file to audit")
    group.add_argument("--stdin", action="store_true",
                       help="read crontab text from stdin")
    group.add_argument("--list-demos", action="store_true",
                       help="list the demo crontabs")
    group.add_argument("--list", action="store_true",
                       help="list past audits from the database")
    parser.add_argument("--system", action="store_true",
                        help="system crontab / cron.d format "
                             "(user column after the schedule)")
    parser.add_argument("--name", default="My crontab",
                        help="name for this audit")
    parser.add_argument("--db", default=DEFAULT_DB,
                        help="SQLite database path "
                             "(default: crontab_audits.db)")
    parser.add_argument("--out", help="write a Markdown report here")
    parser.add_argument("--fail-under", type=int, metavar="SCORE",
                        help="exit 1 if the score is below SCORE "
                             "(useful in scripts/CI)")
    args = parser.parse_args(argv)

    if args.list_demos:
        for key, demo in sorted(DEMO_CRONTABS.items()):
            print("%s — %s" % (key, demo["label"]))
            print("    %s" % demo["description"])
        return 0

    if args.list:
        with dbmod.init_db(args.db) as conn:
            for row in dbmod.list_audits(conn, limit=50):
                print("#%d  %-30s %3d/100 (%s)  %s"
                      % (row["id"], row["name"][:30], row["score"],
                         row["grade"], row["created_at"]))
        return 0

    if args.demo:
        result = run_demo(args.demo)
    else:
        try:
            if args.stdin:
                text = sys.stdin.read()
            else:
                with open(args.file, "r", encoding="utf-8",
                          errors="replace") as fh:
                    text = fh.read()
        except OSError as exc:
            print("Could not read crontab: %s" % exc, file=sys.stderr)
            return 2
        result = audit_crontab(text, name=args.name, system=args.system)

    print_result(result)
    with dbmod.init_db(args.db) as conn:
        audit_id = dbmod.save_audit(conn, result)
    print("\nSaved as audit #%d in %s" % (audit_id, args.db))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(result))
        print("Markdown report written to %s" % args.out)
    if args.fail_under is not None and result["score"] < args.fail_under:
        print("Score %d is below --fail-under %d"
              % (result["score"], args.fail_under), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
