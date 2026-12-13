# Crontab Security Auditor

![Preview](docs/preview.svg)

Audit your own crontab or `/etc/cron.d` text **offline** and get a
score out of 100, a grade (A–F), and per-line findings with
plain-English fixes.

It checks for:

- jobs running as **root unnecessarily** (and `sudo` in cron)
- **`curl | sh` / `wget | sh`** remote-code-execution patterns,
  process substitution, `eval $(curl …)`, base64-piped shells,
  reverse-shell patterns
- scripts in **world-writable folders** (`/tmp`, `/var/tmp`,
  `/dev/shm`) or in **Downloads**
- **relative commands** and unsafe `PATH` entries (PATH hijack risk),
  `LD_PRELOAD` / library-path hijacks
- **`chmod 777`**-style world-writable permissions
- **plaintext secrets** in commands or variables (values are
  **redacted** before they reach findings, reports, or the database)
- **overly frequent** jobs (every minute / every few minutes)
- risky **`@reboot`** commands
- **discarded output** hiding errors (`>/dev/null 2>&1`, empty or
  missing `MAILTO`)
- **long jobs without locking** (backup/rsync/dump with no `flock`)
- **wildcard deletion** (`rm -rf $DIR/*`, `rm -rf /`, `find / -delete`)
- plain-HTTP downloads, disabled TLS verification, invalid schedules,
  duplicate jobs, unescaped `%`

Schedule fields are fully parsed (steps, ranges, lists, month/day
names, `@daily`-style specials) and each job is shown with a
human-readable description like “at 02:30” or “every 5 minutes”.

> ⚠️ **Legal warning:** only audit crontabs from systems you own or
> have written permission to test. This tool is defensive only — it
> reads text and **never executes, installs, or modifies any cron
> job**. The built-in “risky” demo is sample text for the auditor;
> never install or run it.

## Demo scores

| Demo | Score | Grade |
| --- | --- | --- |
| Safe crontab | 100/100 | A |
| Mixed crontab | 76/100 | B |
| Risky crontab | 0/100 | F |

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python3 app.py
# open http://127.0.0.1:3131
```

Paste crontab text or upload a file, tick the system/cron.d box if
your lines have a user column, and audit. Past audits are kept in a
local SQLite database (`crontab_audits.db`, secrets redacted) and each
report can be downloaded as Markdown.

## Run the CLI

```bash
python3 cli.py --list-demos
python3 cli.py --demo risky
crontab -l | python3 cli.py --stdin
python3 cli.py --file /etc/cron.d/myapp --system --out report.md
python3 cli.py --file my-crontab.txt --fail-under 70   # exit 1 if below
python3 cli.py --list
```

## How scoring works

Start at 100. Each finding deducts: critical −25, high −12,
medium −6, low −2, info −0 (floor 0). Grades: A ≥ 90, B ≥ 75,
C ≥ 60, D ≥ 40, F below 40.

## Tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
python3 -m pytest tests/ -q
```

## Files

- `checker.py` — crontab parser and all security checks
- `demo_data.py` — safe / risky / mixed demo crontabs
- `app.py` — Flask web UI on port 3131
- `cli.py` — command-line interface
- `db.py` — SQLite audit history (secrets redacted)
- `report.py` — Markdown report generator
- `templates/`, `static/` — web UI pages, CSS, signature

## License

MIT — see `LICENSE`.

BY: KADIM Mohamed
