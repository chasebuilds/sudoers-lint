"""The findings catalog: one entry per rule id."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class RuleInfo:
    id: str
    name: str
    severity: str
    title: str
    explanation: str
    fix: str


RULES: tuple[RuleInfo, ...] = (
    RuleInfo("SL001", "nopasswd-all", "critical", "NOPASSWD with ALL commands",
             "The user can run any command as the target user without typing a password. Anyone who gets "
             "that account (a stolen session, a malicious package, a browser exploit) gets root with no "
             "further step. A rule whose command is ALL also implies SETENV.",
             "Grant the specific commands needed. Keep password prompts for broad access."),
    RuleInfo("SL002", "all-commands", "high", "ALL commands allowed",
             "The rule allows every command, so it is full administrative access. That may be intended for "
             "admins, but it should be a deliberate, reviewed grant. ALL also implies SETENV, so the caller "
             "can pass environment variables through.",
             "Limit to the commands the role needs, or confirm this account is meant to be a full admin."),
    RuleInfo("SL003", "shell-escape", "high", "Command can escape to a shell",
             "The allowed program is known to run other programs or shell commands (editors, pagers, "
             "interpreters, shells, find, archive tools and similar). Allowing it is close to allowing a "
             "root shell. NOEXEC blocks some of these for dynamically linked programs, but not interpreters "
             "or shells, which run code themselves.",
             "Use sudoedit for editing files, pin exact arguments, or wrap the task in a small root-owned script."),
    RuleInfo("SL004", "wildcard", "medium", "Wildcard in command or arguments",
             "sudo matches arguments with shell-style wildcards, and '*' also matches spaces and slashes. "
             "'/bin/cat /var/log/*' therefore allows '/bin/cat /var/log/../../etc/shadow' and extra "
             "arguments. A directory spec ending in '/' or a regular expression allows every matching command.",
             "Spell out full arguments, or use a wrapper script that validates its input."),
    RuleInfo("SL005", "relative-path", "high", "Command without an absolute path",
             "sudo needs a fully qualified path for commands (visudo rejects relative ones). A relative name "
             "would depend on the caller's PATH, which they control.",
             "Write the full path, for example /usr/bin/systemctl."),
    RuleInfo("SL006", "writable-command", "critical", "Command path or parent directory is writable",
             "Per the supplied manifest, the command file or a directory above it is owned by a non-root "
             "user or is group/world writable. Whoever can write there can replace the program and run "
             "their own code as root.",
             "Make the file and every parent directory root-owned and not writable by group or others."),
    RuleInfo("SL007", "env-keep-dangerous", "high", "env_keep keeps a dangerous variable",
             "Variables such as LD_PRELOAD, LD_LIBRARY_PATH, PYTHONPATH, PERL5LIB, BASH_ENV or NODE_OPTIONS "
             "change which code a program loads. Keeping them lets the caller inject code into root commands.",
             "Remove these names from env_keep. Pass needed settings through a root-owned config file instead."),
    RuleInfo("SL008", "setenv", "high", "SETENV lets the caller set the environment",
             "With SETENV (tag or Defaults setenv) the caller can set any variable on the sudo command line, "
             "which bypasses env_reset for that command, including the dangerous loader variables.",
             "Drop SETENV. Use env_keep for a short list of safe variables if one is needed."),
    RuleInfo("SL009", "env-reset-disabled", "high", "env_reset is turned off",
             "With !env_reset the caller's whole environment is passed to root commands, except for a small "
             "built-in deny list. That is a large attack surface for loader and interpreter variables.",
             "Remove '!env_reset'. env_reset is on by default."),
    RuleInfo("SL010", "use-pty", "medium", "use_pty is off or not set",
             "Without use_pty a command run through sudo shares the user's terminal, so a background process "
             "it leaves behind can push keystrokes into the user's session after sudo exits. Recent sudo "
             "versions turn use_pty on by default; older ones do not. A missing setting is reported as low.",
             "Add 'Defaults use_pty' and remove any '!use_pty'."),
    RuleInfo("SL011", "secure-path", "medium", "secure_path missing or unsafe",
             "secure_path replaces PATH for commands run through sudo. Without it the caller's PATH may be "
             "used to find programs that root commands call. An entry that is relative, empty or '.' or a "
             "writable directory lets the caller plant programs. A missing setting is reported as low.",
             "Set 'Defaults secure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"'."),
    RuleInfo("SL012", "negation-blacklist", "high", "Blacklist built from ALL minus some commands",
             "Rules like 'ALL, !/bin/su' do not work as a restriction: the user can copy the binary to another "
             "name, start a different shell, or use an allowed editor or interpreter to get the same result. "
             "The sudoers manual warns that this pattern rarely works as intended.",
             "List what is allowed instead of what is forbidden."),
    RuleInfo("SL013", "runas-all", "medium", "Runas ALL instead of a specific user",
             "(ALL) means the command can be run as any user, including root and service accounts. A rule "
             "that names the one target user it needs is easier to review and limits damage.",
             "Name the target user, for example (www-data) or (postgres)."),
    RuleInfo("SL014", "duplicate-rule", "low", "Duplicate rule",
             "The same user, host, runas and command appear again with the same tags. It changes nothing but "
             "makes the policy harder to review, and later edits to one copy may be shadowed by the other.",
             "Delete one copy."),
    RuleInfo("SL015", "shadowed-rule", "medium", "Rule is overridden by a later rule",
             "When several entries match, sudo uses the last match, not the most specific. A later rule covers "
             "this one with different tags or negation, so this line's intent (for example NOPASSWD, NOEXEC "
             "or a deny) does not take effect.",
             "Move the specific rule after the broad one, or merge them."),
    RuleInfo("SL016", "parse-error", "high", "Syntax error",
             "The line could not be parsed. sudo refuses to run with a syntax error in its policy, and "
             "everything after a broken line may be read differently than intended.",
             "Fix the syntax and confirm with 'visudo -c' on the target system."),
    RuleInfo("SL017", "include-problem", "medium", "Include problem",
             "An included file is missing, forms a cycle, or is skipped. sudo skips files in an includedir "
             "whose names contain a '.' or end in '~', so 'admins.conf' or 'admins~' are silently ignored.",
             "Fix the include path, or rename skipped files if they were meant to load."),
    RuleInfo("SL018", "undefined-alias", "medium", "Alias used but not defined",
             "A name in alias form (uppercase) is used but never defined. visudo treats this as an error, and "
             "the rule does not grant what its author expected.",
             "Define the alias or fix the typo."),
    RuleInfo("SL019", "authenticate-disabled", "high", "Authentication turned off in Defaults",
             "'!authenticate' makes every matching rule behave like NOPASSWD, including broad ones.",
             "Remove '!authenticate' and use NOPASSWD only on narrow, reviewed commands."),
)

BY_ID = {r.id: r for r in RULES}
