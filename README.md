# sudoers-lint

Offline auditor for sudo policy files. It reads `sudoers` files and `sudoers.d` directories with its own parser, follows includes, expands every alias into a flat rule table (who can run what, as whom, on which host, with which tags), and reports risky rules with an id, a severity, a file:line:col location and a plain explanation.

It never runs `sudo` or `visudo`, never touches the system it runs on, and has no dependencies outside the Python standard library.

![Overview of the HTML report](docs/overview.png)

## Quickstart

```sh
python -m pip install -e ".[dev]"

# lint a policy tree; --root maps absolute include paths (/etc/sudoers.d) into a local copy
sudoers-lint check examples/etc/sudoers --root examples --manifest examples/manifest.toml

# other formats
sudoers-lint check examples/etc/sudoers --root examples --format sarif -o out/sudoers.sarif
sudoers-lint check examples/etc/sudoers --root examples --format html  -o out/report.html
sudoers-lint check examples/etc/sudoers --root examples --format json

# what can this user run?
sudoers-lint explain deploy -f examples/etc/sudoers --root examples --groups examples/group
sudoers-lint explain bob -f examples/etc/sudoers --root examples --host web01

# the findings catalog
sudoers-lint rules

# synthetic corpus and scoring
sudoers-lint corpus out/corpus --files 60 --seed 7
sudoers-lint eval --markdown
```

Sample text output:

```
/etc/sudoers:24:27: high SL012 negation-blacklist: '!/bin/sh' tries to subtract from ALL granted at /etc/sudoers:24:22; this is easy to bypass (via SHELLS)
/etc/sudoers:28:29: medium SL015 shadowed-rule: /usr/bin/apt-get update for dave: its tags NOPASSWD never apply because the later rule at /etc/sudoers:29:18 also matches and the last match wins
/etc/sudoers.d/10-deploy:2:31: critical SL006 writable-command: parent directory /opt/app/bin of the command /opt/app/bin/deploy.sh is writable by group deploy (owner root, group deploy, mode 0775)
5 file(s), 23 effective rule(s), 2 critical, 15 high, 7 medium, 2 low, 2 info
```

### Inputs

| Input | Flag | Notes |
|---|---|---|
| sudoers files or directories | positional (`check`), `-f` (`explain`) | A directory is read like `@includedir`. |
| Root for absolute paths | `--root DIR` | `/etc/sudoers.d` inside a file resolves to `DIR/etc/sudoers.d`. Without it, absolute include paths point at the real filesystem. `..` cannot climb above the root. |
| Manifest | `--manifest FILE` | TOML or JSON list of `{path, owner, group, mode}` for the audited host. Used for writable command and directory checks. |
| Groups | `--groups FILE` (`explain`) | `/etc/group` format or JSON `{"group": ["user", ...]}`. |
| Hostname | `--hostname NAME` | Replaces `%h` in include paths. |
| Fragment mode | `--fragment` | For drop-in files: skips "no global use_pty / secure_path" checks. |

Manifest example (TOML):

```toml
[[paths]]
path = "/opt/app/bin/deploy.sh"
owner = "deploy"
group = "deploy"
mode = "0755"
```

### Exit codes

`check` exits 0 when no finding is at or above `--fail-on` (default `high`), 1 when one is, 2 for usage errors (missing file, bad manifest). `--fail-on never` always exits 0. `--min-severity` hides lower findings from the report.

## What the parser handles

- `User_Alias`, `Runas_Alias`, `Host_Alias`, `Cmnd_Alias` (and `Cmd_Alias`), including several definitions on one line separated by `:`.
- `Defaults` in every scope: global, `Defaults@host`, `Defaults:user`, `Defaults>runas`, `Defaults!cmnd`; boolean negation, `=`, `+=`, `-=`, quoted values.
- User specs with several host sections (`host1 = ... : host2 = ...`), runas lists `(users : groups)`, tags (`NOPASSWD`, `PASSWD`, `NOEXEC`, `EXEC`, `SETENV`, `NOSETENV`, `LOG_INPUT`, `LOG_OUTPUT`, `MAIL`, `FOLLOW`, `INTERCEPT` and their opposites), options (`CWD=`, `CHROOT=`, `TIMEOUT=`, `ROLE=`, `TYPE=` and others), digests (`sha224`/`sha256`/`sha384`/`sha512`, several per command), `sudoedit`, directory specs ending in `/`, and `^...$` regular expressions.
- Runas and tags carry over to the following commands in the same list until changed, as sudo does.
- Negation with `!` in user, host, runas and command lists, and through aliases (`!ALIAS` flips each member).
- Backslash line continuation, comments, `#123` user ids, and escaped characters (`\,` `\:` `\=` `\\` `\*`).
- `#include`, `@include`, `#includedir`, `@includedir`: relative paths resolve against the including file's directory, includedir files are read in sorted order, and names containing a `.` or ending in `~` are skipped as sudo does. Cycles and missing files are reported.
- Parse errors are reported as `file:line:col` and parsing continues on the next line.

Paths written inside sudoers files are handled as POSIX paths (`PurePosixPath`) on every platform, so the tool behaves the same on Windows and Linux.

## Rules catalog

| Id | Name | Default severity | What it flags |
|---|---|---|---|
| SL001 | nopasswd-all | critical | `NOPASSWD` with `ALL` commands. |
| SL002 | all-commands | high | Any rule granting `ALL` commands (also implies `SETENV`). |
| SL003 | shell-escape | high | Programs known to run shells or other programs: editors, pagers, shells, interpreters, exec wrappers, `find`, archive tools, file-writing tools, some clients, package managers, container tools. Interactive tools (editors, pagers) are flagged even with fixed arguments; argument-driven tools (`find`, `tar`, interpreters) only when arguments are free or wildcarded. A shell with free arguments is critical; `NOEXEC` lowers editors and pagers to medium. |
| SL004 | wildcard | medium | Wildcards in the command or its arguments, directory specs, regular expressions. sudo's `*` in arguments also matches spaces and `/`. |
| SL005 | relative-path | high | Commands without an absolute path. |
| SL006 | writable-command | critical | Per the manifest, the command, an interpreter's script argument, or a parent directory is not root-owned or is group/world writable. |
| SL007 | env-keep-dangerous | high | `env_keep` keeps `LD_PRELOAD`, `LD_LIBRARY_PATH`, `PYTHONPATH`, `PERL5LIB`, `BASH_ENV`, `NODE_OPTIONS`, `PATH` and similar (wildcards like `LD_*` included). `-=` removals are not flagged. |
| SL008 | setenv | high | `SETENV` tag on a specific command, or `Defaults setenv`. |
| SL009 | env-reset-disabled | high | `!env_reset` in any scope. |
| SL010 | use-pty | medium | `!use_pty` in any scope (medium), or no global `use_pty` (low). |
| SL011 | secure-path | medium | `secure_path` with relative, empty or `.` entries (medium), a writable directory per manifest (high), or no global `secure_path` (low). |
| SL012 | negation-blacklist | high | `ALL, !/bin/su` style rules, in one list or across lines for an overlapping user. |
| SL013 | runas-all | medium | Runas `ALL` on a specific command. |
| SL014 | duplicate-rule | low | The same user/host/runas/command/tags twice, or an alias defined twice. |
| SL015 | shadowed-rule | medium | An earlier rule whose tags or allow/deny never apply because a later rule covers the same request (sudo uses the last match, not the most specific). |
| SL016 | parse-error | high | Syntax errors. |
| SL017 | include-problem | medium | Missing include, include cycle (high), file skipped in an includedir (info). |
| SL018 | undefined-alias | medium | An uppercase alias name used but never defined, or an alias that refers to itself. |
| SL019 | authenticate-disabled | high | `!authenticate` in any scope. |

`sudoers-lint rules` prints the full explanation and fix for each.

## Outputs

- **text**: one line per finding, related locations indented below it.
- **json**: summary, files read (with who included them), findings, and the effective rule table.
- **SARIF 2.1.0**: all rules in `tool.driver.rules` with `security-severity`, results with `ruleIndex`, regions and related locations. Severity maps critical/high to `error`, medium to `warning`, low/info to `note`. File URIs are the in-policy paths without the leading `/`.
- **html**: one self-contained file (no external fonts, scripts or images) with light and dark themes: overview, filterable findings, effective rule table, files and includes, and the catalog.

| Findings | Rule table | Dark theme |
|---|---|---|
| ![Findings](docs/findings.png) | ![Rule table](docs/rules.png) | ![Dark](docs/overview-dark.png) |

## Evaluation

`sudoers-lint eval` generates a synthetic corpus (60 files per seed, seeds 1, 2 and 3), plants risky lines from templates among clean lines, records the expected `(line, rule)` pairs from the templates themselves, then lints each file and counts matches. Numbers from the current code:

| Rule | Name | Planted | TP | FP | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| SL001 | nopasswd-all | 65 | 65 | 0 | 0 | 1.000 | 1.000 |
| SL002 | all-commands | 187 | 187 | 0 | 0 | 1.000 | 1.000 |
| SL003 | shell-escape | 141 | 115 | 0 | 26 | 1.000 | 0.816 |
| SL004 | wildcard | 118 | 118 | 0 | 0 | 1.000 | 1.000 |
| SL005 | relative-path | 35 | 35 | 0 | 0 | 1.000 | 1.000 |
| SL006 | writable-command | 55 | 55 | 0 | 0 | 1.000 | 1.000 |
| SL007 | env-keep-dangerous | 56 | 56 | 0 | 0 | 1.000 | 1.000 |
| SL008 | setenv | 33 | 33 | 0 | 0 | 1.000 | 1.000 |
| SL009 | env-reset-disabled | 22 | 22 | 0 | 0 | 1.000 | 1.000 |
| SL010 | use-pty | 54 | 54 | 24 | 0 | 0.692 | 1.000 |
| SL011 | secure-path | 55 | 55 | 0 | 0 | 1.000 | 1.000 |
| SL012 | negation-blacklist | 60 | 60 | 0 | 0 | 1.000 | 1.000 |
| SL013 | runas-all | 60 | 60 | 0 | 0 | 1.000 | 1.000 |
| SL014 | duplicate-rule | 22 | 22 | 0 | 0 | 1.000 | 1.000 |
| SL015 | shadowed-rule | 95 | 69 | 0 | 26 | 1.000 | 0.726 |
| SL016 | parse-error | 35 | 35 | 0 | 0 | 1.000 | 1.000 |
| SL018 | undefined-alias | 31 | 31 | 0 | 0 | 1.000 | 1.000 |
| SL019 | authenticate-disabled | 31 | 31 | 0 | 0 | 1.000 | 1.000 |
| **All** | | 1155 | 1103 | 24 | 52 | 0.979 | 0.955 |

The misses are deliberate blind-spot templates, labelled by what is true rather than by what the linter can see:

- **SL003 misses (26):** a renamed copy of an editor (`/usr/local/bin/edit-config`). Nothing in the policy text says what the binary is.
- **SL015 misses (26):** a user's `NOPASSWD` rule followed by a broader `%staffN` rule for a group the user belongs to. The eval passes no groups file, and shadow detection compares names, not resolved membership.
- **SL010 false positives (24):** `Defaults!/usr/bin/sudoreplay !use_pty`, a command-scoped change labelled harmless. The checker flags every `!use_pty`.

SL017 is not in the table because the corpus has no includes; include handling is covered by unit tests instead.

**Read these numbers with care.** One author wrote both the corpus templates and the checks, so a high score mostly shows the checks do what their author meant on inputs shaped like the author's idea of a risky line. It says nothing about real-world precision or recall. The corpus is synthetic; no real host's policy was used anywhere in this project.

## Limits

- Not a replacement for `visudo -c`. sudo's own parser is the authority; this one aims to match the documented grammar but may accept or reject edge cases differently (IPv6 host literals, unusual quoting, very old or very new syntax).
- Policy from LDAP, SSSD or other sudo plugins (`sudoers_nsswitch`, `sudo_ldap`) is not read. Only files.
- No knowledge of the host: users, groups, netgroups, uids, IP ranges and host names are compared as text. `explain` resolves `%group` only from a `--groups` file and marks netgroups, non-Unix groups, uids and IP ranges as not evaluated.
- Shadow detection (SL015) uses name containment, not group resolution, and skips lists that contain negations.
- The escape table is a starting list of well-known programs, matched by file name. Renamed copies, wrappers and custom scripts are invisible to it. A program not in the table can still be dangerous.
- Writable-path checks only know what the manifest says. Without a manifest, SL006 and the writable part of SL011 do not run.
- `Defaults` are checked per entry. The tool does not compute the effective Defaults for a given user, host and command, and it does not know the compiled-in defaults of a particular sudo build (for example whether `use_pty` defaults to on).
- Regular-expression commands (`^...$`) are flagged as wildcards but not interpreted.
- Digest values are parsed but not checked against any file.

## Grammar reference

Behaviour of includes (sorted order, skipped names, relative resolution), the `Defaults` forms, tags, digests, escapes, line continuation, runas syntax and last-match semantics was checked against the sudoers manual page at https://www.sudo.ws/docs/man/sudoers.man/ (first part of the page read).

## Development

```sh
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest
```

CI runs ruff and pytest on Ubuntu and Windows with Python 3.11 and 3.14.

## Related projects

- [ssh-audit-lite](https://github.com/chasebuilds/ssh-audit-lite): offline sshd_config and key auditor
- [win-baseline](https://github.com/chasebuilds/win-baseline): Windows hardening baseline comparator

## License

MIT, see [LICENSE](LICENSE).
