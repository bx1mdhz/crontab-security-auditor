"""Crontab Security Auditor — offline analysis of crontab text.

Parses pasted / uploaded crontab or /etc/cron.d text and flags risky
patterns: jobs running as root unnecessarily, ``curl | sh`` style remote
code execution, world-writable or /tmp script paths, relative commands
(PATH hijack risk), ``chmod 777``, plaintext secrets, overly frequent
jobs, risky ``@reboot`` commands, discarded output hiding errors,
long jobs without locking, and wildcard ``rm -rf`` deletion.

Defensive only: this module NEVER executes, installs, or modifies any
cron job. It only reads text. Secrets found in commands are redacted
before they appear in findings, reports, or the database.
"""

import re

SEVERITIES = ("critical", "high", "medium", "low", "info")
DEDUCTIONS = {"critical": 25, "high": 12, "medium": 6, "low": 2, "info": 0}

SPECIALS = {
    "@reboot": "at every boot",
    "@yearly": "once a year (1 Jan, 00:00)",
    "@annually": "once a year (1 Jan, 00:00)",
    "@monthly": "once a month (1st, 00:00)",
    "@weekly": "once a week (Sunday 00:00)",
    "@daily": "every day at 00:00",
    "@midnight": "every day at 00:00",
    "@hourly": "every hour at minute 0",
}
SPECIAL_RUNS_PER_DAY = {
    "@reboot": 0, "@yearly": 1 / 365, "@annually": 1 / 365,
    "@monthly": 1 / 30, "@weekly": 1 / 7, "@daily": 1,
    "@midnight": 1, "@hourly": 24,
}

MONTH_NAMES = {name: i + 1 for i, name in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun",
     "jul", "aug", "sep", "oct", "nov", "dec"))}
DOW_NAMES = {name: i for i, name in enumerate(
    ("sun", "mon", "tue", "wed", "thu", "fri", "sat"))}
FIELD_SPECS = (
    ("minute", 0, 59, {}),
    ("hour", 0, 23, {}),
    ("day-of-month", 1, 31, {}),
    ("month", 1, 12, MONTH_NAMES),
    ("day-of-week", 0, 7, DOW_NAMES),
)

KNOWN_USERS = {
    "root", "www-data", "nobody", "daemon", "backup", "postgres",
    "mysql", "ubuntu", "debian", "admin", "syslog", "messagebus",
    "systemd-network", "systemd-resolve", "landscape", "pollinate",
    "sshd", "ntp", "chrony", "mongodb", "redis", "git", "jenkins",
    "docker", "kadim", "user", "pi", "ec2-user", "centos", "oracle",
}

# Commands that plausibly need root, so a root job is only informational.
NEEDS_ROOT = (
    "apt", "apt-get", "dnf", "yum", "systemctl", "service ", "mount",
    "umount", "certbot", "logrotate", "sysctl", "iptables", "nft ",
    "useradd", "usermod", "groupadd", "chown", "ufw", "fail2ban",
    "snap ", "dpkg", "rpm ", "/usr/sbin/", "reboot", "shutdown",
    "poweroff", "hwclock", "modprobe", "swapoff", "swapon",
)
# Long-running job hints: these should use flock/locking.
LONG_JOB_HINTS = (
    "backup", "rsync", "tar ", "tar -", "mysqldump", "pg_dump",
    "mongodump", "dump", "sync", "import", "export", "report",
    "cleanup", "clean-up", "find /", "du ", "scan", "index",
    "migrate", "snapshot", "archive", "compress", "gzip", "zip ",
    "rclone", "restic", "borg", "duplicity",
)

SECRET_PATTERNS = (
    (re.compile(r"(?i)\b([A-Za-z0-9_-]*?(?:password|passwd|pwd|secret|"
                r"token|api[_-]?key|access[_-]?key|auth[_-]?key|"
                r"private[_-]?key)[A-Za-z0-9_-]*)(?<!_file)(?<!_path)"
                r"\s*=\s*('[^']*'|\"[^\"]*\"|\S+)"), r"\1=***"),
    (re.compile(r"(?i)(--password|--passwd|--token|--api-key)"
                r"([=\s]+)('[^']*'|\"[^\"]*\"|\S+)"), r"\1\2***"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "***AWS-KEY***"),
    (re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._\-]{8,}"), r"\1 ***"),
    (re.compile(r"(?i)\b(Authorization:\s*\S+)\s+\S+"), r"\1 ***"),
    (re.compile(r"://([^:/@\s]+):([^@/\s]+)@"), r"://\1:***@"),
    # mysql-style attached password: -pSecret123 (but plain -p prompts)
    (re.compile(r"(?i)\b(mysql|mysqldump|mariadb|pg_dump)\b([^|;&]*?)"
                r"(\s-p)([^\s'\"]{3,})"), r"\1\2\3***"),
)


def redact_secrets(text):
    """Replace likely secret values with *** so they are never stored."""
    if not text:
        return text or ""
    out = text
    for pattern, replacement in SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def parse_field(value, lo, hi, names):
    """Expand one cron field to a set of ints, or None if invalid."""
    value = value.strip().lower()
    if not value:
        return None
    result = set()
    for part in value.split(","):
        if not part:
            return None
        step = 1
        base = part
        if "/" in part:
            base, _, step_text = part.partition("/")
            if not step_text.isdigit() or int(step_text) == 0:
                return None
            step = int(step_text)
        if base == "*":
            start, end = lo, hi
        elif "-" in base:
            a, _, b = base.partition("-")
            start = names.get(a, int(a) if a.isdigit() else None)
            end = names.get(b, int(b) if b.isdigit() else None)
            if start is None or end is None:
                return None
        else:
            single = names.get(base, int(base) if base.isdigit() else None)
            if single is None:
                return None
            start = end = single
        if start < lo or end > hi or start > end:
            return None
        result.update(range(start, end + 1, step))
    return result or None


def parse_schedule(fields):
    """Validate 5 schedule fields.

    Returns (parsed_dict, errors). parsed_dict maps field name to a set
    of values; errors is a list of plain-English problems.
    """
    parsed = {}
    errors = []
    if len(fields) != 5:
        return parsed, ["expected 5 schedule fields, got %d" % len(fields)]
    for field, (name, lo, hi, names) in zip(fields, FIELD_SPECS):
        values = parse_field(field, lo, hi, names)
        if values is None:
            errors.append("%s field %r is not valid (allowed %d-%d%s)"
                          % (name, field, lo, hi,
                             " or names" if names else ""))
        else:
            parsed[name] = values
    return parsed, errors


def runs_per_day(schedule_text, parsed):
    """Rough estimate of how many times a job runs per day."""
    if schedule_text in SPECIAL_RUNS_PER_DAY:
        return SPECIAL_RUNS_PER_DAY[schedule_text]
    if len(parsed) < 5:
        return 0
    runs = len(parsed["minute"]) * len(parsed["hour"])
    # Day restrictions thin the schedule out (rough average).
    if len(parsed["day-of-month"]) < 31:
        runs *= len(parsed["day-of-month"]) / 30.0
    if len(parsed["month"]) < 12:
        runs *= len(parsed["month"]) / 12.0
    dow = parsed["day-of-week"] - {7} if 0 in parsed["day-of-week"] \
        else parsed["day-of-week"]
    if len(dow) < 7 and len(parsed["day-of-month"]) == 31:
        runs *= len(dow) / 7.0
    return runs


def describe_schedule(schedule_text, parsed):
    """Human-readable schedule description, best effort."""
    if schedule_text in SPECIALS:
        return SPECIALS[schedule_text]
    if len(parsed) < 5:
        return schedule_text
    minute, hour = parsed["minute"], parsed["hour"]
    if len(minute) == 60 and len(hour) == 24:
        base = "every minute"
    elif len(minute) > 1 and len(hour) == 24 and \
            sorted(minute)[0] == 0 and \
            len(set(b - a for a, b in zip(sorted(minute),
                                           sorted(minute)[1:]))) <= 1:
        step = sorted(minute)[1] - sorted(minute)[0] if len(minute) > 1 else 1
        base = "every %d minutes" % step
    elif len(minute) == 1 and len(hour) == 24:
        base = "every hour at minute %02d" % next(iter(minute))
    elif len(minute) == 1 and len(hour) > 1 and sorted(hour)[0] == 0 and \
            len(set(b - a for a, b in zip(sorted(hour),
                                           sorted(hour)[1:]))) <= 1:
        step = sorted(hour)[1] - sorted(hour)[0]
        base = "every %d hours at minute %02d" % (step, next(iter(minute)))
    elif len(minute) == 1 and len(hour) == 1:
        base = "at %02d:%02d" % (next(iter(hour)), next(iter(minute)))
    else:
        base = "schedule %s" % schedule_text
    dow = parsed["day-of-week"]
    if dow == {1, 2, 3, 4, 5}:
        base += ", Monday-Friday"
    elif len(dow) < 7 and len(parsed["day-of-month"]) == 31:
        names = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
        days = sorted({d % 7 for d in dow})
        base += " on " + ", ".join(names[d] for d in days)
    if len(parsed["day-of-month"]) < 31:
        base += " on day(s) %s of the month" % (
            ", ".join(str(d) for d in sorted(parsed["day-of-month"])))
    return base


def _finding(findings, severity, check, title, detail, fix, line=None):
    findings.append({
        "severity": severity, "check": check, "title": title,
        "detail": detail, "fix": fix, "line": line,
    })


def _tokens(command):
    return re.findall(r"'[^']*'|\"[^\"]*\"|\S+", command)


def _unwrap(command):
    """Strip common wrappers; return (effective_command, wrappers)."""
    wrappers = []
    cmd = command.strip()
    changed = True
    while changed:
        changed = False
        for pattern, name in (
            (r"^sudo\s+(?:-u\s+\S+\s+)?", "sudo"),
            (r"^flock\s+(?:-\S+\s+)*\S+\s+", "flock"),
            (r"^timeout\s+(?:-\S+\s+)*\d+[smhd]?\s+", "timeout"),
            (r"^nice\s+(?:-n\s+\S+\s+)?", "nice"),
            (r"^ionice\s+(?:-\S+\s+\S+\s+)*", "ionice"),
            (r"^env\s+(?:\w+=\S+\s+)+", "env"),
            (r"^(?:\w+=\S+\s+)+", "env-assignment"),
            (r"^cd\s+\S+\s*(?:&&|;)\s*", "cd"),
            (r"^/usr/bin/(?:flock|timeout|nice|env)\s+(?:-\S+\s+)*"
             r"(?:\S+\s+)?", "wrapper"),
        ):
            m = re.match(pattern, cmd)
            if m:
                wrappers.append(name)
                cmd = cmd[m.end():].strip()
                changed = True
                break
    return cmd, wrappers


def _first_command(command):
    effective, wrappers = _unwrap(command)
    parts = _tokens(effective)
    return (parts[0].strip("'\"") if parts else ""), effective, wrappers


def _script_paths(command):
    """Tokens that look like scripts being run (not output files)."""
    paths = []
    tokens = [t.strip("'\";,") for t in _tokens(command)]
    effective_first, _, _ = _first_command(command)
    for i, clean in enumerate(tokens):
        prev = tokens[i - 1] if i else ""
        is_script_ext = re.search(r"\.(sh|bash|py|pl|rb|php|js)$", clean)
        in_risky_dir = clean.startswith(
            ("/tmp/", "/var/tmp/", "/dev/shm/", "~/", "./", "../"))
        run_position = clean == effective_first or prev in (
            "sh", "bash", "zsh", "python", "python3", "perl", "ruby",
            "sudo", "source", ".") or prev.endswith(
            ("/sh", "/bash", "/python3", "/python"))
        if is_script_ext or (in_risky_dir and run_position):
            if clean not in paths:
                paths.append(clean)
    return paths


def _check_env_line(findings, name, value, lineno):
    upper = name.upper()
    if upper == "PATH":
        entries = value.strip("'\"").split(":")
        bad = [e for e in entries
               if e in ("", ".") or e.startswith(("/tmp", "/var/tmp",
                                                  "/dev/shm", "~"))
               or "/Downloads" in e or e.startswith("/home/")]
        if bad:
            _finding(
                findings, "high", "path-hijack",
                "Unsafe PATH entry",
                "Line %d sets PATH with entr%s %s. A writable or "
                "current-directory entry lets an attacker plant a fake "
                "command that cron will run instead of the real one."
                % (lineno, "y" if len(bad) == 1 else "ies",
                   ", ".join(repr(b) for b in bad)),
                "Use only trusted system folders, e.g. "
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:"
                "/sbin:/bin — never '.' or a home/tmp folder.",
                lineno)
    if upper in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH",
                 "PERL5LIB", "RUBYLIB"):
        risky = upper == "LD_PRELOAD" or any(
            p in value for p in (".", "/tmp", "/home/", "~"))
        if risky:
            _finding(
                findings,
                "critical" if upper == "LD_PRELOAD" else "high",
                "library-hijack",
                "%s set in crontab" % upper,
                "Line %d sets %s. This can force cron jobs to load "
                "attacker-controlled code libraries." % (lineno, upper),
                "Remove %s from the crontab. Set it only inside a "
                "specific, reviewed script if truly needed." % upper,
                lineno)
    if upper == "MAILTO" and value.strip("'\" ") == "":
        _finding(
            findings, "medium", "output-discarded",
            "MAILTO is empty — errors go nowhere",
            "Line %d sets MAILTO to empty, so cron throws away job "
            "output and error messages instead of mailing them."
            % lineno,
            "Set MAILTO to an address you read, or redirect each job "
            "to a log file you check.",
            lineno)
    if upper == "SHELL" and not value.strip("'\"").startswith("/"):
        _finding(
            findings, "medium", "path-hijack",
            "SHELL is not an absolute path",
            "Line %d sets SHELL=%s. A relative shell path depends on "
            "PATH and can be hijacked." % (lineno, value),
            "Use an absolute path such as SHELL=/bin/bash.",
            lineno)
    if re.search(r"(?i)(password|passwd|secret|token|api[_-]?key)",
                 upper) and not upper.endswith(("_FILE", "_PATH")) \
            and value.strip("'\" "):
        _finding(
            findings, "high", "plaintext-secret",
            "Plaintext secret in crontab variable %s" % upper,
            "Line %d stores a secret in %s inside the crontab. "
            "Crontabs are often readable by other users and end up in "
            "backups. (Value redacted in this report.)" % (lineno, upper),
            "Move the secret to a file only the job's user can read "
            "(chmod 600) or a secret manager, and rotate it — it may "
            "already have been exposed.",
            lineno)


def _check_job(findings, job, env):
    line = job["line"]
    command = job["command_raw"]
    lower = command.lower()
    user = job.get("user")
    schedule = job["schedule"]
    first, effective, wrappers = _first_command(command)
    scripts = _script_paths(command)
    is_root = user == "root"
    via_sudo = "sudo" in wrappers or re.search(r"(^|\s)sudo\s", lower)

    # --- remote code execution: curl|sh and friends -----------------
    pipe_to_shell = re.search(
        r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?"
        r"(/bin/|/usr/bin/)?(sh|bash|zsh|python3?|perl|ruby)\b", lower)
    proc_sub = re.search(
        r"\b(bash|sh|source|\.)\s+<\(\s*(curl|wget)\b", lower)
    eval_remote = re.search(r"\beval\b[^;]*\$\(\s*(curl|wget)\b", lower)
    base64_pipe = re.search(
        r"base64\s+(-d|--decode)\b[^|]*\|\s*(sh|bash)\b", lower)
    if pipe_to_shell or proc_sub or eval_remote or base64_pipe:
        _finding(
            findings, "critical", "remote-code-execution",
            "Downloads and runs code directly (curl | sh pattern)",
            "Line %d pipes downloaded content straight into a shell. "
            "If the server or connection is compromised, cron runs "
            "whatever it receives — automatically, again and again%s."
            % (line, ", as root" if is_root or via_sudo else ""),
            "Download the script to a file first, check it (and its "
            "checksum/signature), store it in a root-owned folder, "
            "then run that fixed copy.",
            line)
    if re.search(r"\b(curl|wget)\b[^|;&]*\bhttp://", lower):
        _finding(
            findings, "medium", "plain-http",
            "Downloads over plain HTTP",
            "Line %d fetches over http://, so anyone on the network "
            "path can read or change what is downloaded." % line,
            "Use https:// URLs only for downloads in cron jobs.",
            line)
    if re.search(r"\bcurl\b[^|;&]*\s(-k|--insecure)\b", lower) or \
            re.search(r"\bwget\b[^|;&]*--no-check-certificate", lower):
        _finding(
            findings, "high", "tls-verification-off",
            "TLS certificate checking disabled",
            "Line %d downloads with certificate verification turned "
            "off, so a fake server can feed cron anything." % line,
            "Remove -k / --insecure / --no-check-certificate and fix "
            "the real certificate problem instead.",
            line)
    if re.search(r"\bnc\b[^|;&]*\s-e\b", lower) or "/dev/tcp/" in lower \
            or re.search(r"\bbash\s+-i\b", lower):
        _finding(
            findings, "critical", "reverse-shell",
            "Reverse-shell pattern",
            "Line %d contains a netcat / interactive-shell pattern "
            "typical of a backdoor. If you did not put this here, "
            "treat the machine as compromised." % line,
            "Remove the job, investigate how it got there, and check "
            "for other persistence (other crontabs, systemd timers, "
            "SSH keys).",
            line)

    # --- destructive deletion ---------------------------------------
    rm_match = re.search(r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(.+)", command)
    if rm_match:
        targets = rm_match.group(2)
        if re.search(r"(^|\s)(/|/\*|~/?|~/\*|\$HOME/?|\.\./?\*?|\*|"
                     r"/home/\*|/etc|/var|/usr)(\s|$|;|&)", targets):
            _finding(
                findings, "critical", "wildcard-deletion",
                "rm -rf on a broad / wildcard target",
                "Line %d runs rm with recursive/force flags on %s. One "
                "wrong variable or working directory can delete the "
                "whole system or every home folder."
                % (line, redact_secrets(targets.strip())[:80]),
                "Delete one exact, absolute folder only, check the "
                "variable is non-empty first (rm -rf \"${DIR:?}\"/* "
                "is still risky — prefer find with -maxdepth and "
                "-mtime), and test with echo first.",
                line)
        elif "*" in targets or "$" in targets:
            _finding(
                findings, "high", "wildcard-deletion",
                "rm -rf with wildcard or variable target",
                "Line %d deletes %s recursively. If the variable is "
                "empty or the wildcard matches more than expected, "
                "cron deletes the wrong files unattended."
                % (line, redact_secrets(targets.strip())[:80]),
                "Guard the variable (${VAR:?}), use an exact absolute "
                "path, and consider find ... -mtime +N -delete with "
                "a -maxdepth limit.",
                line)
    if re.search(r"\bfind\s+/\s", lower) and \
            ("-delete" in lower or re.search(r"-exec\s+rm\b", lower)):
        _finding(
            findings, "critical", "wildcard-deletion",
            "find / with deletion",
            "Line %d searches from the filesystem root and deletes "
            "matches. A small mistake in the pattern can wipe system "
            "files." % line,
            "Start find in one exact folder, add -maxdepth, and run "
            "it once without -delete to see what would be removed.",
            line)

    # --- plaintext secrets ------------------------------------------
    secret_hit = any(p.search(command) for p, _ in SECRET_PATTERNS)
    if secret_hit:
        _finding(
            findings, "high", "plaintext-secret",
            "Plaintext secret in cron command",
            "Line %d appears to contain a password/token in the "
            "command itself. Crontabs and process lists expose it to "
            "other users. (Value redacted in this report.)" % line,
            "Read the secret from a chmod-600 file or secret manager "
            "inside the script, and rotate the exposed secret.",
            line)

    # --- chmod 777 / world-writable ---------------------------------
    if re.search(r"\bchmod\b[^|;&]*\b(777|666|a\+rwx|a\+w|o\+w|"
                 r"ugo\+rwx)\b", lower):
        _finding(
            findings, "high", "chmod-777",
            "chmod makes files world-writable (777-style)",
            "Line %d grants everyone write access. Any local user (or "
            "compromised service) can then modify files that cron "
            "later runs%s." % (line, " as root" if is_root else ""),
            "Use the least permission that works: 755 for scripts, "
            "644 for data, 600 for secrets — and a dedicated owner.",
            line)
    if re.search(r"\bchmod\s+\+x\b", lower) and \
            any(p in lower for p in ("/tmp/", "/var/tmp/", "/dev/shm/",
                                     "downloads")):
        _finding(
            findings, "medium", "chmod-777",
            "Makes a downloaded/tmp file executable",
            "Line %d chmod +x a file in a shared/download folder, a "
            "common step before running untrusted code." % line,
            "Only make reviewed files executable, from a folder only "
            "the job's user can write to.",
            line)

    # --- script locations -------------------------------------------
    for path in scripts:
        pl = path.lower()
        if pl.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            _finding(
                findings, "high", "tmp-script",
                "Runs a script from a world-writable folder",
                "Line %d runs %s. /tmp-style folders are writable by "
                "everyone, so another user can replace the script "
                "before cron runs it%s."
                % (line, path, " — as root" if is_root else ""),
                "Move the script to a folder only its owner can write "
                "(e.g. /usr/local/lib/<job>/ for root jobs, or the "
                "user's home with 700 permissions).",
                line)
        elif "/downloads/" in pl or pl.startswith("~/downloads"):
            _finding(
                findings, "high", "downloads-script",
                "Runs a script from a Downloads folder",
                "Line %d runs %s from Downloads, where browsers drop "
                "untrusted files. A downloaded file with the same "
                "name would be executed by cron." % (line, path),
                "Keep cron scripts in a dedicated folder, not "
                "Downloads, and review them before scheduling.",
                line)
        elif pl.startswith(("./", "../", "~/")):
            _finding(
                findings, "medium", "relative-script",
                "Runs a script via a relative/home path",
                "Line %d runs %s. Relative paths depend on cron's "
                "working directory, and home folders are often "
                "writable by other processes." % (line, path),
                "Use the script's full absolute path in a folder only "
                "the job's user can write to.",
                line)

    # --- absolute paths / PATH hijack -------------------------------
    bare = first and not first.startswith("/") and \
        first not in ("cd", "export", "umask", "test", "[", "echo",
                      "printf", "flock", "timeout") and \
        "/" not in first
    if bare:
        path_set = "PATH" in env
        _finding(
            findings, "low" if path_set else "medium", "relative-command",
            "Command without an absolute path",
            "Line %d runs %r without a full path, so cron searches "
            "PATH. %s"
            % (line, first,
               "Your PATH is set, but absolute paths are still safer."
               if path_set else
               "No PATH is set in this crontab, so the search path "
               "may not be what you expect."),
            "Use the full path (find it with: command -v %s), e.g. "
            "/usr/bin/%s." % (first, first),
            line)
    if first.startswith("./") or first.startswith("../"):
        _finding(
            findings, "medium", "relative-command",
            "Runs a program from the current directory",
            "Line %d runs %s. Whoever can write to cron's working "
            "directory controls what executes." % (line, first),
            "Use the program's full absolute path.",
            line)

    # --- running as root / sudo -------------------------------------
    if is_root:
        needs = any(k in lower for k in NEEDS_ROOT)
        risky = bool(pipe_to_shell or scripts and any(
            s.lower().startswith(("/tmp/", "/var/tmp/", "/dev/shm/",
                                  "~/", "./")) or "/downloads/" in s.lower()
            for s in scripts))
        if risky:
            _finding(
                findings, "high", "root-job",
                "Risky job runs as root",
                "Line %d runs as root and involves downloaded, tmp, "
                "or home-folder code. A compromise there becomes a "
                "full root compromise." % line,
                "Run it as a dedicated unprivileged user, from a "
                "root-owned script, or split the small part that "
                "truly needs root.",
                line)
        elif needs:
            _finding(
                findings, "info", "root-job",
                "Job runs as root (looks like system maintenance)",
                "Line %d runs as root; the command looks like system "
                "maintenance that may need it. Just double-check it "
                "really does." % line,
                "Keep root only for the parts that need it; drop to a "
                "service user for the rest.",
                line)
        else:
            _finding(
                findings, "medium", "root-job",
                "Job runs as root — is that necessary?",
                "Line %d runs as root, but nothing in the command "
                "obviously needs full privileges. Root cron jobs turn "
                "small bugs into full system compromise." % line,
                "Run it as a dedicated unprivileged user (least "
                "privilege), giving that user only the files it needs.",
                line)
    if via_sudo and not is_root:
        _finding(
            findings, "medium", "root-job",
            "Job uses sudo",
            "Line %d uses sudo, which in cron means passwordless sudo "
            "— effectively a root job, and a sign the permissions "
            "model needs a look." % line,
            "Run the job directly as the user it needs (system "
            "crontab user column), with file permissions set for "
            "that user instead of sudo.",
            line)

    # --- frequency ----------------------------------------------------
    runs = job.get("runs_per_day", 0)
    if runs >= 720:
        _finding(
            findings, "high", "too-frequent",
            "Job runs every minute or two",
            "Line %d runs about %d times a day. Very frequent jobs "
            "can pile up if one run is slow, hammer services, and "
            "hide in log noise." % (line, int(runs)),
            "Slow it down if you can; if it must run this often, add "
            "flock locking and a timeout so runs cannot overlap.",
            line)
    elif runs >= 288:
        _finding(
            findings, "medium", "too-frequent",
            "Job runs every few minutes",
            "Line %d runs about %d times a day. Check it finishes "
            "well before the next run starts." % (line, int(runs)),
            "Add flock locking (and a timeout) so a slow run cannot "
            "overlap the next one.",
            line)

    # --- @reboot ------------------------------------------------------
    if schedule == "@reboot":
        risky = bool(pipe_to_shell or via_sudo or is_root or
                     re.search(r"\bnc\b|/dev/tcp/", lower) or
                     any(s.lower().startswith(("/tmp/", "~/", "./"))
                         for s in scripts) or bare)
        _finding(
            findings, "high" if risky else "low", "reboot-job",
            "@reboot job%s" % (" with risky command" if risky else ""),
            "Line %d runs at every boot. %s"
            % (line,
               "Combined with root/downloaded/tmp code, this is a "
               "classic persistence pattern — make sure you put it "
               "there." if risky else
               "Boot jobs are easy to forget; make sure this one is "
               "still needed and documented."),
            "Prefer a systemd service/timer with logging, or keep "
            "@reboot only for reviewed, absolute-path commands.",
            line)

    # --- discarded output ---------------------------------------------
    if re.search(r"(&>|>>?\s*)/dev/null\s+2>&1", command) or \
            re.search(r"2>&1\s*>>?\s*/dev/null", command) or \
            re.search(r"&>\s*/dev/null", command):
        _finding(
            findings, "medium", "output-discarded",
            "All output thrown away (>/dev/null 2>&1)",
            "Line %d discards both output and errors. If this job "
            "fails every night, you will never know." % line,
            "Redirect to a log file instead (>> /var/log/<job>.log "
            "2>&1) with log rotation, or set MAILTO and let errors "
            "be mailed.",
            line)
    elif re.search(r"2>\s*/dev/null", command):
        _finding(
            findings, "low", "output-discarded",
            "Errors thrown away (2>/dev/null)",
            "Line %d discards error messages, so failures are "
            "invisible." % line,
            "Send errors to a log file (2>> /var/log/<job>.err) or "
            "let cron mail them via MAILTO.",
            line)
    elif re.search(r">\s*/dev/null", command):
        _finding(
            findings, "info", "output-discarded",
            "Standard output discarded",
            "Line %d discards normal output but errors can still be "
            "mailed/logged. Fine if intentional." % line,
            "Keep error output going somewhere you check.",
            line)

    # --- locking for long jobs ----------------------------------------
    long_hint = next((h for h in LONG_JOB_HINTS
                      if re.search(r"\b" + re.escape(h.strip()) +
                                   r"\b", lower)), None)
    has_lock = "flock" in lower or "lockfile" in lower or \
        re.search(r"mkdir\s+\S*\.lock", lower)
    if long_hint and not has_lock:
        _finding(
            findings, "medium" if runs >= 24 else "low", "no-locking",
            "Long job without locking",
            "Line %d looks like a long job (%s) with no flock/lock. "
            "If one run is slow, the next run starts on top of it — "
            "corrupting backups or doubling load."
            % (line, long_hint.strip()),
            "Wrap it: flock -n /var/lock/<job>.lock <command> so a "
            "second copy exits instead of overlapping.",
            line)

    # --- misc -----------------------------------------------------------
    if re.search(r"(?<!\\)%", command):
        _finding(
            findings, "low", "percent-sign",
            "Unescaped % in cron command",
            "Line %d contains %%, which cron turns into a newline — "
            "the command may not run as written (common with "
            "date +%%Y-%%m-%%d)." % line,
            "Escape percent signs as \\% in crontab commands.",
            line)
    if re.search(r"\bLD_PRELOAD\s*=", command):
        _finding(
            findings, "critical", "library-hijack",
            "LD_PRELOAD in cron command",
            "Line %d sets LD_PRELOAD, forcing a library into the "
            "program — a classic backdoor technique." % line,
            "Remove it unless you can explain exactly why it is "
            "there; investigate if you cannot.",
            line)


def parse_crontab(text, system=False):
    """Parse crontab text into (jobs, env, findings, stats).

    ``system=True`` means /etc/crontab or /etc/cron.d format, where a
    user column follows the schedule. Without it, a known username in
    that position is still auto-detected.
    """
    jobs, env, findings = [], {}, []
    stats = {"total_lines": 0, "jobs": 0, "comments": 0,
             "env_vars": 0, "blank": 0, "invalid": 0}
    seen = {}
    lines = (text or "").splitlines()
    stats["total_lines"] = len(lines)

    for lineno, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line:
            stats["blank"] += 1
            continue
        if line.startswith("#"):
            stats["comments"] += 1
            continue
        env_match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
        first_word = line.split(None, 1)[0]
        if env_match and first_word not in SPECIALS and \
                not re.match(r"^[\d\*]", line):
            name, value = env_match.group(1), env_match.group(2).strip()
            if re.search(r"(?i)(password|passwd|secret|token|api[_-]?key)",
                         name) and not name.upper().endswith(
                             ("_FILE", "_PATH")) and value.strip("'\" "):
                env[name.upper()] = "***"
            else:
                env[name.upper()] = redact_secrets(value)
            stats["env_vars"] += 1
            _check_env_line(findings, name, value, lineno)
            continue

        if first_word in SPECIALS:
            schedule = first_word
            rest = line[len(first_word):].strip()
            parsed, errors = {}, []
        else:
            parts = line.split(None, 5)
            if len(parts) < 6:
                stats["invalid"] += 1
                _finding(
                    findings, "medium", "parse-error",
                    "Line does not look like a cron job",
                    "Line %d: %r — expected 5 schedule fields plus a "
                    "command, an @special, a comment, or NAME=value."
                    % (lineno, redact_secrets(line)[:80]),
                    "Fix or comment out this line; cron ignores (or "
                    "mis-runs) lines it cannot parse.",
                    lineno)
                continue
            schedule = " ".join(parts[:5])
            rest = parts[5].strip()
            parsed, errors = parse_schedule(parts[:5])
            for error in errors:
                stats["invalid"] += 1
                _finding(
                    findings, "medium", "invalid-schedule",
                    "Invalid schedule",
                    "Line %d: %s. Cron will not run this job as "
                    "intended." % (lineno, error),
                    "Use minute hour day-of-month month day-of-week, "
                    "e.g. 30 2 * * * for 02:30 daily.",
                    lineno)

        user = None
        rest_parts = rest.split(None, 1)
        if rest_parts and (system or rest_parts[0] in KNOWN_USERS) and \
                len(rest_parts) == 2 and \
                re.match(r"^[a-z_][a-z0-9_-]*$", rest_parts[0]):
            # Only treat as user column if what follows looks like a
            # command (absolute path or known wrapper/command start).
            following = rest_parts[1]
            if system or following.startswith(("/", "cd ", "flock",
                                               "sudo", "env ")):
                user, rest = rest_parts[0], following
        if not rest:
            stats["invalid"] += 1
            _finding(
                findings, "medium", "parse-error",
                "Schedule with no command",
                "Line %d has a schedule but no command to run." % lineno,
                "Add the command, or remove the line.",
                lineno)
            continue

        job = {
            "line": lineno,
            "schedule": schedule,
            "description": describe_schedule(schedule, parsed),
            "user": user,
            "command": redact_secrets(rest),
            "command_raw": rest,
            "runs_per_day": round(runs_per_day(schedule, parsed), 2),
        }
        jobs.append(job)
        stats["jobs"] += 1

        key = (schedule, user, rest)
        if key in seen:
            _finding(
                findings, "low", "duplicate-job",
                "Duplicate cron job",
                "Line %d duplicates line %d exactly — the job runs "
                "twice at the same time." % (lineno, seen[key]),
                "Remove one copy.",
                lineno)
        else:
            seen[key] = lineno

    return jobs, env, findings, stats


def audit_crontab(text, name="My crontab", system=False):
    """Audit crontab text; returns a JSON-friendly result dict."""
    jobs, env, findings, stats = parse_crontab(text, system=system)
    for job in jobs:
        _check_job(findings, job, env)

    if jobs and "MAILTO" not in env:
        _finding(
            findings, "low", "output-discarded",
            "No MAILTO set",
            "This crontab sets no MAILTO, so job output/errors go to "
            "the local mailbox, which is often never read.",
            "Add MAILTO=you@example.com at the top, or redirect each "
            "job to a log file you check.",
            None)
    if not jobs:
        _finding(
            findings, "info", "no-jobs",
            "No cron jobs found",
            "No job lines were found in the text provided.",
            "Paste a crontab (crontab -l) or a /etc/cron.d file to "
            "audit it.",
            None)

    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]),
                                 f["line"] or 0))
    score = max(0, 100 - sum(DEDUCTIONS[f["severity"]] for f in findings))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    public_jobs = [{k: v for k, v in j.items() if k != "command_raw"}
                   for j in jobs]
    return {
        "name": name,
        "system": bool(system),
        "score": score,
        "grade": grade_for(score),
        "findings": findings,
        "counts": counts,
        "jobs": public_jobs,
        "env": env,
        "stats": stats,
    }
