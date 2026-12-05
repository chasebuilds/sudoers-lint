"""Known escape-capable programs.

Each entry names a category and a mode:
- interactive: the escape works from inside the program, so fixed arguments do not help
  (an editor or pager opened on a fixed file can still start a shell).
- arguments: the escape needs attacker-chosen arguments or input, so it matters when the rule
  allows any arguments or uses wildcards.

Mechanisms are described by category, in general terms. This table is a starting list, not a
complete inventory: any program the rule allows can be dangerous if it can write files, load
plugins or run other programs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MECHANISMS = {
    "editor": "Editors can run shell commands or open a shell from inside the editing session.",
    "pager": "Pagers can run shell commands from their prompt, so anything they display becomes a shell.",
    "shell": "This is a shell. Running it through sudo is a root shell.",
    "interpreter": "Interpreters run arbitrary code given as arguments, files or standard input.",
    "exec-wrapper": "Runs whatever program is given in its arguments, so it hands out any command.",
    "finder": "Has options that run other programs for each match.",
    "archiver": "Archive tools have options that run external programs or write files to any path.",
    "file-write": "Can overwrite, move or change permissions on any file, for example the sudoers file or a root shell profile.",
    "client": "Has a built-in command that runs local shell commands or helper programs.",
    "package-manager": "Can install packages or run hook and maintainer scripts as root.",
    "container": "Can start a privileged container with the host filesystem mounted.",
    "debugger": "Can run code inside processes or start programs under its control.",
    "service-tool": "Some subcommands open a pager or an editor, which can start a shell.",
}


@dataclass(frozen=True)
class EscapeEntry:
    name: str
    category: str
    mode: str  # interactive | arguments

    @property
    def mechanism(self) -> str:
        return MECHANISMS[self.category]


def _add(table: dict, category: str, mode: str, names: str) -> None:
    for n in names.split():
        table[n] = EscapeEntry(n, category, mode)


TABLE: dict[str, EscapeEntry] = {}
_add(TABLE, "editor", "interactive", "vi vim view rvim nvim ex vimdiff emacs nano pico ed joe jed mcedit")
_add(TABLE, "pager", "interactive", "less more most pg man journalctl")
_add(TABLE, "shell", "arguments", "sh bash dash zsh ksh mksh csh tcsh fish ash busybox")
_add(TABLE, "interpreter", "arguments", "python python2 python3 perl ruby node nodejs php lua irb tclsh wish expect awk gawk mawk nawk sed jjs rlwrap")
_add(TABLE, "exec-wrapper", "arguments", "env xargs nice ionice nohup timeout strace ltrace stdbuf taskset chroot setsid flock time unshare nsenter script watch sudo su runuser doas")
_add(TABLE, "finder", "arguments", "find")
_add(TABLE, "archiver", "arguments", "tar zip unzip rsync cpio 7z")
_add(TABLE, "file-write", "arguments", "cp mv tee dd install chmod chown chgrp ln truncate")
_add(TABLE, "client", "interactive", "ftp mysql psql sqlite3 mail")
_add(TABLE, "client", "arguments", "ssh scp sftp openssl tcpdump git curl wget socat nc ncat crontab")
_add(TABLE, "package-manager", "arguments", "apt apt-get dpkg yum dnf rpm pip pip3 npm gem snap make")
_add(TABLE, "container", "arguments", "docker podman kubectl ctr nerdctl lxc")
_add(TABLE, "debugger", "interactive", "gdb")
_add(TABLE, "service-tool", "arguments", "systemctl")

SYSTEMCTL_PAGER_SUBCOMMANDS = {"status", "show", "cat", "help", "edit", "list-units", "list-unit-files",
                               "list-timers", "list-sockets", "list-dependencies", "list-jobs", "log-level"}


def lookup(path: str) -> EscapeEntry | None:
    base = path.rsplit("/", 1)[-1]
    for candidate in (base, base.split(".")[0], re.sub(r"[\d.]+$", "", base)):
        if candidate in TABLE:
            return TABLE[candidate]
    return None


def is_risky(entry: EscapeEntry, args_mode: str, args: str | None) -> bool:
    if args_mode in ("any", "wildcard"):
        return True
    if entry.name == "systemctl":
        first = (args or "").split()
        return bool(first) and first[0] in SYSTEMCTL_PAGER_SUBCOMMANDS
    return entry.mode == "interactive"
