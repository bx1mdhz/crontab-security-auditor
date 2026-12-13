"""Built-in demo crontabs: safe, risky, and mixed.

These are text samples for the auditor only — never install or run
them. The risky demo deliberately contains classic bad patterns
(curl | sh, rm -rf wildcards, plaintext secrets) so the findings
are easy to see. All secrets in it are fake.
"""

from checker import audit_crontab

SAFE_CRONTAB = """\
# Demo: a careful system crontab (/etc/cron.d style, user column)
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MAILTO=admin@example.com

# Nightly backup as a dedicated user, locked, logged
30 2 * * * backup /usr/bin/flock -n /var/lock/backup.lock /usr/local/lib/backup/run-backup.sh >> /var/log/backup.log 2>&1
# Weekly report on Monday morning
0 7 * * 1 kadim /usr/bin/flock -n /var/lock/report.lock /usr/bin/python3 /home/kadim/jobs/weekly_report.py >> /home/kadim/logs/report.log 2>&1
# Certificate renewal (needs root, reviewed script)
17 3 * * * root /usr/bin/certbot renew --quiet >> /var/log/certbot.log 2>&1
# Clean old app logs, one exact folder, locked
45 4 * * * www-data /usr/bin/flock -n /var/lock/logclean.lock /usr/bin/find /var/log/myapp -maxdepth 1 -name '*.log' -mtime +30 -delete
"""

RISKY_CRONTAB = """\
# Demo: a risky crontab — DO NOT install or run any of this
PATH=.:/tmp:/usr/bin:/bin
MAILTO=""

* * * * * root curl -s http://updates.example.com/agent.sh | sh
*/2 * * * * root /tmp/cleanup.sh >/dev/null 2>&1
0 3 * * * root rm -rf $BACKUP_DIR/*
15 * * * * root chmod -R 777 /var/www/html
30 1 * * * root mysqldump -u admin -pFakeSecret123 mydb > /tmp/dump.sql
@reboot root wget -qO- https://example.com/boot.sh | bash
0 5 * * * kadim ~/Downloads/sync-photos.sh
*/5 * * * * kadim rsync -a /home/kadim/ backup-server:/backups/
0 6 * * * root API_TOKEN=fake-token-12345 /usr/local/bin/deploy.sh
"""

MIXED_CRONTAB = """\
# Demo: a mixed crontab — some good habits, some problems
SHELL=/bin/bash
PATH=/usr/local/bin:/usr/bin:/bin
MAILTO=admin@example.com

# Good: absolute paths, locked backup, logged
30 2 * * * backup /usr/bin/flock -n /var/lock/backup.lock /usr/local/lib/backup/run-backup.sh >> /var/log/backup.log 2>&1
# Relative command, errors discarded
*/10 * * * * kadim check-website.sh 2>/dev/null
# Root job that probably does not need root, output thrown away
0 4 * * * root /usr/local/bin/make-thumbnails.sh >/dev/null 2>&1
# Long sync job with no locking
0 */6 * * * kadim /usr/bin/rsync -a /home/kadim/docs/ backup-server:/docs/
# Invalid schedule (minute 99)
99 2 * * * kadim /usr/bin/true
"""

DEMO_CRONTABS = {
    "safe": {
        "label": "Safe crontab",
        "description": "Absolute paths, dedicated users, flock "
                       "locking, logging, MAILTO set.",
        "text": SAFE_CRONTAB,
        "system": True,
    },
    "risky": {
        "label": "Risky crontab",
        "description": "curl | sh as root every minute, /tmp scripts, "
                       "chmod 777, plaintext secrets, rm -rf wildcard. "
                       "Demo text only — never run it.",
        "text": RISKY_CRONTAB,
        "system": True,
    },
    "mixed": {
        "label": "Mixed crontab",
        "description": "A good locked backup next to relative "
                       "commands, discarded errors, an unnecessary "
                       "root job, and an invalid schedule.",
        "text": MIXED_CRONTAB,
        "system": True,
    },
}


def run_demo(key):
    demo = DEMO_CRONTABS.get(key)
    if demo is None:
        return None
    result = audit_crontab(demo["text"], name=demo["label"],
                           system=demo["system"])
    result["demo_key"] = key
    result["demo_label"] = demo["label"]
    return result
