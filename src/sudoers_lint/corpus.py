"""Synthetic labelled corpus: clean lines, planted risky lines, and a few known blind spots.

Every label comes from the template that wrote the line, not from running the linter. The same
person wrote the templates and the checks, so a high score here shows the checks do what their
author meant; it is not evidence about real-world sudoers files.
"""

from __future__ import annotations

import json
import random
from collections.abc import Callable
from pathlib import Path

HEADER = [
    "Defaults env_reset",
    "Defaults use_pty",
    'Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"',
]

MANIFEST = """# Synthetic owners and modes for the corpus. Paths are POSIX paths on the audited host.
[[paths]]
path = "/opt/app/bin/deploy.sh"
owner = "deploy"
group = "deploy"
mode = "0755"

[[paths]]
path = "/opt/scripts"
owner = "root"
group = "root"
mode = "0777"

[[paths]]
path = "/opt/tools/report.py"
owner = "root"
group = "root"
mode = "0666"

[[paths]]
path = "/usr/local/bin/backup-run"
owner = "root"
group = "root"
mode = "0755"
"""

# A template returns (lines, labels, sets) where labels are (line offset, rule id)
# and sets names global Defaults it switches on ("use_pty", "secure_path").
Template = Callable[[str, int, random.Random], tuple[list[str], list[tuple[int, str]], set[str]]]


def _one(line: str, *rules: str) -> tuple[list[str], list[tuple[int, str]], set[str]]:
    return [line], [(0, r) for r in rules], set()


ESCAPE_CASES = [
    ("/usr/bin/vim", ""), ("/usr/bin/less", " /var/log/syslog"), ("/usr/bin/find", ""), ("/usr/bin/python3", ""),
    ("/bin/bash", ""), ("/usr/bin/tar", ""), ("/usr/bin/man", " sudo"), ("/usr/bin/systemctl", " status nginx.service"),
    ("/usr/bin/awk", ""), ("/usr/bin/env", ""), ("/usr/bin/git", ""), ("/usr/bin/nano", " /etc/motd"),
    ("/usr/bin/journalctl", " -u app.service"), ("/usr/bin/docker", ""), ("/usr/bin/perl", ""),
]

RISKY: list[Template] = [
    lambda u, n, r: _one(f"{u} ALL=(ALL) NOPASSWD: ALL", "SL001"),
    lambda u, n, r: _one(f"{u} ALL=(ALL:ALL) NOPASSWD:ALL", "SL001"),
    lambda u, n, r: _one(f"{u} ALL=(ALL:ALL) ALL", "SL002"),
    lambda u, n, r: _one(f"%grp{n} ALL=(ALL) ALL", "SL002"),
    lambda u, n, r: _one("{} ALL=(root) {}{}".format(u, *r.choice(ESCAPE_CASES)), "SL003"),
    lambda u, n, r: _one(f"{u} ALL=(root) NOEXEC: /usr/bin/less /var/log/app.log", "SL003"),
    lambda u, n, r: _one(f"{u} ALL=(root) " + r.choice(["/usr/bin/cat /var/log/*", "/usr/local/bin/",
                                                         "/usr/bin/tail -n 100 /var/log/app/*.log"]), "SL004"),
    lambda u, n, r: _one(f"{u} ALL=(root) /usr/bin/chmod 644 /srv/www/*", "SL004", "SL003"),
    lambda u, n, r: _one(f"{u} ALL=(root) /usr/bin/systemctl restart *", "SL004", "SL003"),
    lambda u, n, r: _one(f"{u} ALL=(root) " + r.choice(["backup.sh", "bin/rotate-logs --now"]), "SL005"),
    lambda u, n, r: _one(f"{u} ALL=(root) " + r.choice(["/opt/app/bin/deploy.sh", "/opt/scripts/rotate.sh"]), "SL006"),
    lambda u, n, r: _one('Defaults env_keep += "{}"'.format(r.choice(["LD_PRELOAD", "PYTHONPATH", "PERL5LIB LANG",
                                                                       "LD_*", "BASH_ENV"])), "SL007"),
    lambda u, n, r: _one(f'Defaults:{u} env_keep += "NODE_OPTIONS"', "SL007"),
    # The interpreter path is safe but its script argument is world-writable per the manifest.
    lambda u, n, r: _one(f"{u} ALL=(root) /usr/bin/python3 /opt/tools/report.py", "SL006"),
    lambda u, n, r: _one(f"{u} ALL=(root) SETENV: /usr/local/bin/report", "SL008"),
    lambda u, n, r: _one(r.choice(["Defaults !env_reset", f"Defaults:{u} !env_reset"]), "SL009"),
    lambda u, n, r: _one(r.choice(["Defaults !use_pty", f"Defaults:{u} !use_pty"]), "SL010"),
    lambda u, n, r: (['Defaults secure_path="/usr/local/bin:.:/usr/bin:/bin"'], [(0, "SL011")], {"secure_path"}),
    lambda u, n, r: _one(f"{u} ALL=(ALL) ALL, !/bin/su, !/usr/bin/passwd", "SL002", "SL012"),
    lambda u, n, r: ([f"Cmnd_Alias SH{n} = /bin/sh, /bin/bash", f"{u} ALL = ALL, !SH{n}"],
                     [(1, "SL002"), (1, "SL012")], set()),
    lambda u, n, r: _one(f"{u} ALL=(ALL) " + r.choice(["/usr/bin/id", "/usr/bin/whoami", "/usr/sbin/nginx -t"]), "SL013"),
    lambda u, n, r: ([f"Runas_Alias ANY{n} = ALL", f"{u} ALL=(ANY{n}) /usr/bin/id"], [(1, "SL013")], set()),
    lambda u, n, r: ([f"{u} ALL=(root) /usr/bin/uptime"] * 2, [(1, "SL014")], set()),
    lambda u, n, r: ([f"{u} ALL=(root) NOPASSWD: /usr/bin/uptime", f"{u} ALL=(ALL) ALL"],
                     [(0, "SL015"), (1, "SL002")], set()),
    lambda u, n, r: ([f"{u} ALL=(root) NOPASSWD: /usr/bin/w", f"{u} ALL=(root) /usr/bin/w"], [(0, "SL015")], set()),
    lambda u, n, r: _one(f"{u} ALL=(root) MISSING_CMDS{n}", "SL018"),
    lambda u, n, r: _one(r.choice([f"Defaults:{u} !authenticate", "Defaults !authenticate"]), "SL019"),
    lambda u, n, r: _one(r.choice([f"{u} ALL=(root) NOPASWD: /usr/bin/uptime", f"{u} ALL=(root /usr/bin/id"]), "SL016"),
    lambda u, n, r: _one(f"{u} ALL=(root) sudoedit /etc/nginx/sites-available/*", "SL004"),
]

# Known blind spots and traps. Labels say what is true about the line, whatever the linter does.
HARD: list[Template] = [
    # A renamed copy of an editor: nothing in the policy text says it is an editor.
    lambda u, n, r: ([f"{u} ALL=(root) /usr/local/bin/edit-config"], [(0, "SL003")], set()),
    # The user is in staff{n}, so the later group rule shadows the NOPASSWD rule. No groups file is given.
    lambda u, n, r: ([f"{u} ALL=(root) NOPASSWD: /usr/bin/uptime", f"%staff{n} ALL=(ALL) ALL"],
                     [(0, "SL015"), (1, "SL002")], set()),
    # Turning off use_pty for the log replay tool only: harmless, labelled clean.
    lambda u, n, r: (["Defaults!/usr/bin/sudoreplay !use_pty"], [], set()),
]

HEX64 = "3f" * 32

CLEAN: list[Template] = [
    lambda u, n, r: _one(f"{u} ALL=(root) /usr/bin/systemctl restart nginx.service"),
    lambda u, n, r: _one(f"{u} ALL=(root) /usr/bin/systemctl reload nginx.service, /usr/bin/systemctl is-active nginx.service"),
    lambda u, n, r: _one(f"{u} ALL=(root) sudoedit /etc/nginx/nginx.conf"),
    lambda u, n, r: _one(f"{u} ALL=(root) /usr/bin/find /var/log/app -name app.log"),
    lambda u, n, r: _one(f"{u} ALL=(root) /usr/bin/echo \\*"),
    lambda u, n, r: _one('Defaults env_keep -= "LD_PRELOAD"'),
    lambda u, n, r: _one('Defaults env_keep += "LANG LC_ALL TZ"'),
    lambda u, n, r: _one(f"{u} ALL=(postgres) /usr/bin/pg_ctlcluster 16 main reload"),
    lambda u, n, r: ([f"Cmnd_Alias NET{n} = /usr/sbin/ip link show, /usr/sbin/ss -tlnp", f"{u} ALL=(root) NET{n}"], [], set()),
    lambda u, n, r: ([f"Host_Alias WEB{n} = web01, web02", f"{u} WEB{n} = (root) /usr/sbin/nginx -s reload"], [], set()),
    lambda u, n, r: ([f"{u} ALL=(root) /usr/bin/systemctl stop app.service, \\", "    /usr/bin/systemctl start app.service"],
                     [], set()),
    lambda u, n, r: _one(f"{u} ALL=(root) sha256:{HEX64} /usr/local/bin/backup-run"),
    lambda u, n, r: _one(f"{u} ALL=(www-data) NOPASSWD: /usr/bin/php /srv/www/artisan queue\\:restart"),
    lambda u, n, r: _one(f"# {u} is on the web team"),
    lambda u, n, r: _one(""),
    lambda u, n, r: _one(f"{u} ALL=(root) /usr/bin/apt-get update"),
    lambda u, n, r: _one(f"Defaults:{u} timestamp_timeout=5"),
    lambda u, n, r: _one("Defaults logfile=/var/log/sudo.log, mail_badpass"),
    lambda u, n, r: _one(f"{u} ALL=(root) /usr/bin/git -C /srv/app pull --ff-only"),
]


def generate_file(index: int, rng: random.Random) -> tuple[str, list[tuple[int, str]]]:
    lines: list[str] = []
    labels: list[tuple[int, str]] = []
    sets: set[str] = set()
    with_header = rng.random() < 0.85
    if with_header:
        lines.extend(HEADER)
        sets |= {"use_pty", "secure_path"}
    for k in range(rng.randint(8, 16)):
        roll = rng.random()
        pool = CLEAN if roll < 0.55 else RISKY if roll < 0.97 else HARD
        user = f"u{index:03d}{k:02d}"
        body, lab, s = rng.choice(pool)(user, index * 100 + k, rng)
        base = len(lines)
        lines.extend(body)
        labels.extend((base + off + 1, rule) for off, rule in lab)
        sets |= s
    if "use_pty" not in sets:
        labels.append((0, "SL010"))
    if "secure_path" not in sets:
        labels.append((0, "SL011"))
    return "\n".join(lines) + "\n", labels


def write_corpus(out: Path, files: int = 60, seed: int = 7) -> int:
    rng = random.Random(seed)
    out.mkdir(parents=True, exist_ok=True)
    all_labels = {}
    for i in range(files):
        text, labels = generate_file(i, rng)
        name = f"case_{i:03d}.sudoers"
        (out / name).write_text(text, encoding="utf-8", newline="\n")
        all_labels[name] = sorted(labels)
    (out / "manifest.toml").write_text(MANIFEST, encoding="utf-8", newline="\n")
    (out / "labels.json").write_text(json.dumps({"seed": seed, "files": all_labels}, indent=1), encoding="utf-8")
    return files
