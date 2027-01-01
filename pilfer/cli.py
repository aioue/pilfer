# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
# heavily borrows from this excellent repo https://github.com/dellis23/ansible-toolkit

# pilfer - decrypt all ansible vault files recursively for search/editing
# pilfer [open|close|rekey|set]

import argparse
import contextlib
import functools
import json
import os
import re
import sys
import textwrap
from typing import NoReturn

import ansible.constants as C
from ansible.utils.path import unfrackpath

from pilfer import __version__, completion, find_keys
from pilfer.errors import (
    EXIT_STATUS,
    PilferError,
    error_code,
    print_failure,
    rel_dir,
    safe_text,
)
from pilfer.open_close import open_vault_files, recrypt_vault_files
from pilfer.publish import project_session_lock
from pilfer.rekey import rekey_vault_files
from pilfer.scan import open_sidecar_targets
from pilfer.session import (
    backup_lost_but_encrypted,
    in_directory,
    load_session,
    never_opened,
    refuse_planted_session_links,
    session_dir_above,
    session_is_incomplete,
    session_is_open,
    vault_dir_has_artifacts,
)
from pilfer.vault_secrets import VaultSources, load_vault, sources_from_args, warn_unused_sources
from pilfer.vault_set import (
    CHECK_PLACEHOLDER,
    DRY_RUN_UNCHECKED,
    read_value,
    result_record,
    set_keys,
    warn_value_on_argv,
)

# Help layout, after gh and ripgrep: summary, Usage, Examples, then option
# groups. argparse prints Usage first, so _Parser.format_help reorders.
# ansible-vault's short spellings. They work and are named in the help text,
# not in the option column, where they made the -p line wrap.
_HIDDEN_ALIASES = frozenset({"--vault-pass-file", "--ask-vault-pass"})


class _HelpFormatter(argparse.RawDescriptionHelpFormatter):
    def __init__(self, prog, **kwargs):
        # Wide enough that "-p, --vault-password-file FILE" keeps its help on one line.
        kwargs.setdefault("max_help_position", 32)
        super().__init__(prog, **kwargs)

    def add_usage(self, usage, actions, groups, prefix=None):
        # add_subparsers passes prefix="" to build each subcommand's prog.
        super().add_usage(usage, actions, groups, "Usage: " if prefix is None else prefix)

    def _split_lines(self, text, width):
        # break_on_hyphens off: a flag such as --no-include-encrypted-vars must not split.
        text = self._whitespace_matcher.sub(" ", text).strip()
        return textwrap.wrap(text, width, break_on_hyphens=False)

    def _format_action(self, action):
        if isinstance(action, argparse._SubParsersAction):
            # List the commands without argparse's "COMMAND" header line.
            format_sub = super()._format_action
            return "".join(format_sub(sub) for sub in action._get_subactions())
        return super()._format_action(action)

    def _format_action_invocation(self, action):
        """'-p, --long METAVAR' rather than argparse's '-p METAVAR, --long METAVAR'."""
        if not action.option_strings:
            return super()._format_action_invocation(action)
        if isinstance(action, argparse.BooleanOptionalAction):
            # One "--[no-]name" entry instead of two flags.
            return action.option_strings[0].replace("--", "--[no-]", 1)
        names = ", ".join(s for s in action.option_strings if s not in _HIDDEN_ALIASES)
        if action.nargs == 0:
            return names
        return (
            f"{names} {self._format_args(action, self._get_default_metavar_for_optional(action))}"
        )


class _Parser(argparse.ArgumentParser):
    """Help reads: summary, Usage, Examples (epilog), option groups, then notes."""

    def __init__(self, *args, notes: str = "", **kwargs):
        kwargs.setdefault("formatter_class", _HelpFormatter)
        kwargs["add_help"] = False
        super().__init__(*args, **kwargs)
        self._notes = notes
        self._optionals.title = "Options"
        self._positionals.title = "Arguments"
        self.add_argument("-h", "--help", action="help", help="Show this help")

    # Set by _build_argument_parser on every parser when the command line asks
    # for --json, so a usage error prints as the JSON error line too.
    json_errors = False

    def error(self, message) -> NoReturn:
        if self.json_errors:
            print_failure(message, "usage", as_json=True, prefix="")
            self.exit(2)
        super().error(message)

    def format_help(self):
        formatter = self._get_formatter()
        formatter.add_text(self.description)
        formatter.add_usage(self.usage, self._actions, self._mutually_exclusive_groups)
        formatter.add_text(self.epilog)
        for group in self._action_groups:
            formatter.start_section(group.title)
            formatter.add_text(group.description)
            formatter.add_arguments(group._group_actions)
            formatter.end_section()
        formatter.add_text(self._notes)
        return formatter.format_help()


_TOP_EXAMPLES = """
Examples:
  pilfer open                           decrypt the vault files in this tree
  pilfer close                          re-encrypt them when you are done
  pilfer status                         is anything still decrypted?
  pilfer find-keys '*token*'            which vault files hold a key like this
  pilfer create vault.yml db_password   add a key without opening anything
  pilfer update db_password             replace its value, in whichever file holds it
  pilfer delete db_password             remove one, from whichever file holds it
  pilfer agent-guide                    usage notes for AI coding agents
"""

_TOP_NOTES = """
Run 'pilfer COMMAND --help' for a command's options.
Vault passwords load the way ansible-vault loads them; the order is in
https://github.com/aioue/pilfer/blob/master/docs/passwords.md
Never commit while a session is open, and check close's exit status.
"""

_OPEN_EXAMPLES = """
Examples:
  pilfer open                               whole-file vaults only
  pilfer open --include-encrypted-vars      inline !vault values too
  pilfer open -p ~/.ansible-vault/.vault-file
"""

_OPEN_NOTES = """
With --include-encrypted-vars, each inline !vault value becomes quoted plaintext
followed by a '# pilfer:vault:N' marker. Leave the marker in place: close uses
it to re-encrypt the value.

Exit status: 0 done, 1 failed, 2 usage error, 3 no vault password, 4 a session
is already open (here, or one elsewhere holds files under this directory),
130 interrupted.
"""

_CLOSE_EXAMPLES = """
Examples:
  pilfer close
  pilfer close --confirm-delete             accept deleted inline values
  pilfer close -p ~/.ansible-vault/.vault-file
"""

_CLOSE_NOTES = """
Close re-encrypts whatever open decrypted, inline values included, so it needs
no --include-encrypted-vars. Each edited value is encrypted with the vault id
and password that decrypted it, as ansible-vault edit does, so close needs the
same password sources as open.

Exit status: 0 done, 1 failed (files that failed stay open; fix them and run
close again) or could not delete the files open wrote (named; every file is
encrypted), 2 usage error, 3 no vault password, 7 no session open in this
directory, 130 interrupted.
"""

_STATUS_EXAMPLES = """
Examples:
  pilfer status                             is a session open, and which files
  pilfer status --json                      the same as one JSON object
"""

_STATUS_NOTES = """
Status reads the session list in the current directory, else the nearest one
above it. It also lists files under this directory that a session opened in
another directory left decrypted (elsewhere). It prints paths, never values,
needs no vault password and changes nothing. The text view tags each file
whole-file or inline; --json calls these file and inline.

An incomplete session is one where open was interrupted before it decrypted
anything; 'pilfer close' clears it. Orphaned means plaintext may be left with
no session list to close it (.vault/ holds backups, or a .pilfer-open file has
no list above it): run 'pilfer open' for recovery steps. --json "root" is the
session's directory. "open": true with empty "files" and "elsewhere" means
nothing holds plaintext; 'pilfer close' clears the list.

Exit status: 0 on success (open or not), 2 on an error.

With --json a failure prints one line on stdout instead of the error message:
{"error": "...", "code": "...", "files": [...]}. code is one of error, usage,
no_password, session_open, key_not_found, key_exists, ambiguous_key,
no_session, interrupted. It never holds a value.
"""

_SET_EXAMPLES = """
Examples:
  pilfer set secrets.yml db_password        prompts for the value, hidden
  pilfer set secrets.yml aws.prod.secret_key
  pilfer set secrets.yml 'users[0].password'
  printf '%s' "$TOKEN" | pilfer set secrets.yml api_token
  pilfer set secrets.yml api_token -- '-starts-with-a-dash'
  pilfer set --dry-run secrets.yml db_password      check only, read no value
"""

_SET_NOTES = """
Set adds KEY or replaces its value, whichever applies, so a script can repeat it.
To only add a key use 'pilfer create'; to only replace one, 'pilfer update'.

KEY is a name or a Jinja-style path: aws.prod.secret_key, users[0].password,
aws['key.with.dots']. Missing mappings along a path are created. A new key is
appended; an existing scalar is replaced in place, keeping its inline comment.

The value is stored as a quoted string, so yes, no and 0123 stay strings. A
value containing {{, {% or {# is stored as !unsafe so Ansible does not template
it. An existing !unsafe tag is kept only when Ansible would still load the new
text as that string, and a value that needs !unsafe but would not stay a string
is refused.

set refuses:
  - a plaintext file, and a file open in a pilfer session
  - a new top-level name that is not a YAML identifier or that YAML reads as a
    bool or null
  - a path through a non-mapping, a missing list index, or a flow mapping
    other than an empty {}
  - a key path that touches a YAML anchor, alias or << merge, and a target
    that is a mapping, list or block scalar (not a single value): use a pilfer
    open session

Leave VALUE out to read it from stdin: a hidden prompt on a terminal, otherwise
the whole input minus one trailing newline. A VALUE argument shows in ps and in
shell history.

Without a terminal, set stops with an error instead of waiting: when nothing is
on stdin, and when a password prompt (-J, --vault-id LABEL@prompt) has nobody to
answer it. Use -p FILE or --vault-id LABEL@FILE and pipe the value in.

A value that is already stored is left alone: the file is not rewritten and set
prints "unchanged". --dry-run runs the same checks, prints what would be added
or updated and writes nothing. It needs the vault password. A VALUE on the
command line is checked too (empty, NUL, a value YAML would not store back
unchanged); without one it reads no stdin and checks only the file and key, and
says so.

Exit status: 0 done (or unchanged), 1 refused or failed, 2 usage error, 3 no
vault password, 4 the file is open in a pilfer session.

With --json a failure prints one line on stdout instead of the error message:
{"error": "...", "code": "...", "files": [...]}. code is one of error, usage,
no_password, session_open, key_not_found, key_exists, ambiguous_key,
no_session, interrupted. It never holds a value.
"""

_FIND_EXAMPLES = """
Examples:
  pilfer find-keys db_password          exact name
  pilfer find-keys '*token*'            glob (quote it)
  pilfer find-keys -E '^ha_(url|token)$'
  pilfer find-keys --path 'aws.*.secret_key'
  pilfer find-keys --json '*token*'     one JSON object per line, for scripts
"""

_FIND_NOTES = """
Do not put an option between patterns: 'find-keys --json a b', not
'find-keys a --json b'.
A pattern matches the whole key name. Several patterns match if any one does,
and no pattern lists every key. Files that are open in a session are read from
their plaintext and tagged (open).

Exit status: 0 a key matched, 1 none matched, 2 an error (any kind).

With --json a failure prints one line on stdout instead of the error message:
{"error": "...", "code": "...", "files": [...]}. code is one of error, usage,
no_password, session_open, key_not_found, key_exists, ambiguous_key,
no_session, interrupted. It never holds a value.
"""

_CREATE_EXAMPLES = """
Examples:
  pilfer create secrets.yml db_password     prompts for the value, hidden
  pilfer create secrets.yml aws.prod.secret_key
  printf '%s' "$TOKEN" | pilfer create secrets.yml api_token
  pilfer create --dry-run secrets.yml db_password   check only, read no value
"""

_CREATE_NOTES = """
Create never replaces anything: when KEY is in FILE already, whatever its value,
it stops before it asks for one. 'pilfer update' replaces the value of a key that
exists, and 'pilfer set' does either. Create looks in FILE only, so it does not
notice the same key in another file; 'pilfer find-keys KEY' does.

Key paths, how the value is read and stored, and the other refusals are the same
as for 'pilfer set'; see 'pilfer set --help'.

Exit status: 0 done, 1 refused or failed, 2 usage error, 3 no vault password, 4
the file is open in a pilfer session, 8 the key exists.

With --json a failure prints one line on stdout instead of the error message:
{"error": "...", "code": "...", "files": [...]}. code is one of error, usage,
no_password, session_open, key_not_found, key_exists, ambiguous_key,
no_session, interrupted. It never holds a value.
"""

_UPDATE_EXAMPLES = """
Examples:
  pilfer update db_password                 prompts for the value, hidden
  pilfer update aws.prod.secret_key
  pilfer update db_password --file inventory/group_vars/prod/secrets.yml
  printf '%s' "$TOKEN" | pilfer update api_token
  pilfer update --dry-run db_password       which file changes; reads no value
"""

_UPDATE_NOTES = """
Update finds the file that holds KEY. If several files do, it lists them and
asks for --file. It never adds a key: 'pilfer create FILE KEY' does.
Value rules, the leading-dash rule and the anchor, merge and non-scalar target
refusals are the same as for 'pilfer set'.
It refuses when a file it could not read or decrypt might hold the key; pass
--file FILE.
Files open in a pilfer session are refused. Without a terminal, update stops
with an error instead of waiting, as set does. A value that is already stored
prints "unchanged" and the file is not rewritten. --dry-run prints "would
update" and writes nothing.

Exit status: 0 done (or unchanged), 1 refused or failed, 2 usage error, 3 no
vault password, 4 the file is open in a pilfer session, 5 key not found, 6 key
in several files (pass --file). A key that is not found while some file could
not be read exits 1, since that file may hold it.

With --json a failure prints one line on stdout instead of the error message:
{"error": "...", "code": "...", "files": [...]}. code is one of error, usage,
no_password, session_open, key_not_found, key_exists, ambiguous_key,
no_session, interrupted. It never holds a value.
"""

_DELETE_EXAMPLES = """
Examples:
  pilfer delete --dry-run db_password       which file changes; writes nothing
  pilfer delete db_password
  pilfer delete 'users[0].password'
  pilfer delete db_password --file inventory/group_vars/prod/secrets.yml
  pilfer delete --include-encrypted-vars api.token
"""

_DELETE_NOTES = """
Delete finds the file that holds KEY as update does, and removes the key, its
value and a comment on the value's last line. It does not ask first: run
--dry-run to preview. Only git, or another backup, can bring the value back.

Comment lines above the key stay, and delete says how many there are. When KEY
is the last one in a mapping, the mapping is left empty as {}; pilfer create
can add keys to it again.

delete refuses:
  - a mapping or a list: delete its keys one at a time
  - a list item (users[0]), which would renumber the items after it
  - a key in a flow mapping ({a: 1}), and a key path that touches a YAML
    anchor, alias or << merge: use a pilfer open session
  - a file open in a pilfer session
  - when a file it could not read or decrypt might hold the key: pass --file
    FILE

Exit status: 0 done, 1 refused or failed, 2 usage error, 3 no vault password, 4
the file is open in a pilfer session, 5 key not found, 6 key in several files
(pass --file). A key that is not found while some file could not be read exits
1, since that file may hold it.

With --json a failure prints one line on stdout instead of the error message:
{"error": "...", "code": "...", "files": [...]}. code is one of error, usage,
no_password, session_open, key_not_found, key_exists, ambiguous_key,
no_session, interrupted. It never holds a value.
"""

_GET_EXAMPLES = """
Examples:
  pilfer get db_password | psql ...         pipe the value into a command
  PGPASSWORD="$(pilfer get db_password)" psql ...
  pilfer get aws.prod.secret_key
  pilfer get db_password --file inventory/group_vars/prod/secrets.yml
  pilfer get --include-encrypted-vars api.token | some-command
  pilfer get --show db_password             print to the terminal, with a newline
"""

_GET_NOTES = """
Get finds the file that holds KEY exactly as 'pilfer update' does: it lists the
files and asks for --file when several hold it, and it refuses a missing key, a
file it could not read that might hold the key, a file open in a pilfer session,
and a path that touches a YAML anchor, alias or << merge.
The value is decrypted in memory and written to stdout. Nothing is written to
disk and the tree is not changed.
On a terminal get refuses to print, and reads no password, unless you pass
--show; --show then adds a newline. When stdout is a pipe or file the value is
written exactly as stored, with no trailing newline.
Only a single value is printed: a string as its exact text, a number or boolean
as YAML writes it (5432, 1.5, true). A mapping, a list, null and an empty string
are refused.

Exit status: 0 printed, 1 refused or failed, 2 usage error, 3 no vault password,
4 the file is open in a pilfer session, 5 key not found, 6 key in several files
(pass --file), 141 output closed. get has no --json: stdout carries the value,
so its errors stay on stderr; 'pilfer find-keys --json KEY' lists the files.
"""

_REKEY_EXAMPLES = """
Examples:
  pilfer rekey --dry-run \\
      --old-vault-password-file OLD --new-vault-password-file NEW
  pilfer rekey --yes \\
      --old-vault-password-file OLD --new-vault-password-file NEW
  pilfer rekey --new-vault-id prompt
"""

_REKEY_NOTES = """
The old password loads as it does for open: --old-vault-password-file,
--old-vault-id and Ansible's config. Values keep their vault-id label unless
--new-vault-id names one. A tree on several vault passwords is refused.

Inline !vault values are included by default. Rekey refuses a tree with !vault
values in a form pilfer cannot rewrite, because they would stay on the old
password. It also refuses when any file in the tree cannot be read or is
over 64 MiB and contains $ANSIBLE_VAULT; or a pilfer marker (so it might be a
vault). It also refuses a whole-file vault whose plaintext holds inline !vault
values.

The REKEY prompt needs a terminal; without one, pass --yes. A password prompt
(--old-vault-id LABEL@prompt, --new-vault-id prompt) needs one too.

Exit status: 0 done, 1 refused or failed, 2 usage error, 3 no vault password
(old or new), 4 a session is open, 130 interrupted.
"""

_COMPLETION_EXAMPLES = f"""
Examples:
  pilfer completion zsh > {completion.SAVE_TO["zsh"]}
  pilfer completion bash > {completion.SAVE_TO["bash"]}
"""

_COMPLETION_NOTES = """
Create the directory first, then open a new shell.
zsh:   add 'fpath=(~/.zfunc $fpath)' above compinit in ~/.zshrc
bash:  needs the bash-completion package
It completes commands, options and file paths, never key names. pilfer only
prints the script: it writes nothing outside the project.
"""


_AGENT_GUIDE_EXAMPLES = """
Examples:
  pilfer agent-guide                        print the guide
  mkdir -p ~/.agents/skills/pilfer && \\
      pilfer agent-guide > ~/.agents/skills/pilfer/SKILL.md
"""

_AGENT_GUIDE_NOTES = """
The guide is an Agent Skills SKILL.md. Save it where your agent reads skills.
Claude Code reads ~/.claude/skills/pilfer/SKILL.md. Run the command again after
upgrading pilfer to refresh the copy.
"""


def _hides_unrecognized_set_value(message: str) -> bool:
    """True when argparse would print a single-dash positional as an option.

    `pilfer set file key -secret` is reported as an unrecognized argument, and
    the message quotes the token. A double-dash token is a mistyped flag
    (`--typo`); that one stays in the message.
    """
    marker = "unrecognized arguments:"
    if marker not in message:
        return False
    tokens = message.split(marker, 1)[1].split()
    return any(token.startswith("-") and not token.startswith("--") for token in tokens)


# The commands that take a secret as VALUE, which a usage error must not echo.
_VALUE_COMMANDS = frozenset({"set", "create", "update"})
# The commands that take --json.
_JSON_COMMANDS = frozenset({"status", "find-keys", "delete", *_VALUE_COMMANDS})


def _wants_json(argv: list[str]) -> bool:
    """True when argv runs a command that takes --json and passes it (before any --)."""
    if not argv or argv[0] not in _JSON_COMMANDS:
        return False
    options = argv[: argv.index("--")] if "--" in argv else argv
    return "--json" in options


def _refuse_attached_short_option(argv: list[str]) -> None:
    """Exit 2 when a set/update token looks like a short option with an attached argument.

    argparse reads a VALUE such as `-hunter2` as `-h`, and `-pa55word` as `-p a55word`
    (then warns about a password file named after the secret). Neither error path can be
    hooked safely, so refuse before parsing, without echoing the token.
    """
    if not argv or argv[0] not in _VALUE_COMMANDS:
        return
    for token in argv[1:]:
        if token == "--":
            return
        if (
            token.startswith("-")
            and not token.startswith("--")
            and len(token) > 2
            and not re.fullmatch(r"-\d+|-\d*\.\d+", token)
        ):
            message = (
                "put -- before a value that starts with -; "
                "write options as separate words (for example -p FILE)"
            )
            print_failure(message, "usage", as_json=_wants_json(argv), prefix="pilfer: error: ")
            raise SystemExit(2)


# ansible-vault's own type for --vault-password-file: ~ and $VARS expanded, made
# absolute, a final symlink left alone so an adjacent script config still
# resolves. Built from ansible.utils.path, not ansible.cli's unfrack_path:
# importing ansible.cli exits under a non-UTF-8 locale, and --help and
# --version must not need it.
_UNFRACK_PATH = functools.partial(unfrackpath, follow=False)


def _add_vault_options(parser, help_text: str) -> None:
    """The vault flags of ansible-vault (add_vault_options), plus -p for pilfer's old flag."""
    group = parser.add_argument_group(
        "Vault password",
        # Hand-wrapped: RawDescriptionHelpFormatter does not wrap group text.
        "Sources load in ansible-vault's order; see\n"
        "https://github.com/aioue/pilfer/blob/master/docs/passwords.md\n"
        "A password script named by ansible.cfg runs even with -p; do not\n"
        "run this in a tree you have not reviewed.",
    )
    group.add_argument(
        "--vault-id",
        action="append",
        default=[],
        dest="vault_ids",
        metavar="ID",
        help="Vault identity, as for ansible-vault: [label@]FILE or [label@]prompt",
    )
    # -p and -J cannot be combined; -p itself repeats.
    exclusive = group.add_mutually_exclusive_group()
    exclusive.add_argument(
        "-p",
        "--vault-password-file",
        "--vault-pass-file",
        action="append",
        default=[],
        dest="vault_password_files",
        metavar="FILE",
        type=_UNFRACK_PATH,
        help=f"{help_text}. Also --vault-pass-file",
    )
    exclusive.add_argument(
        "-J",
        "--ask-vault-password",
        "--ask-vault-pass",
        action="store_true",
        default=C.DEFAULT_ASK_VAULT_PASS,
        dest="ask_vault_pass",
        help="Ask for the vault password (not with -p). Also --ask-vault-pass",
    )


def _add_quiet_option(parser) -> None:
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Hide messages about skipped nested git repos",
    )


def _add_json_result_option(parser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        help="One JSON object: file, key, action, dry_run, value_checked",
    )


_DEFAULT_PASSWORD_HELP = (
    "Password file or script; repeatable (default: Ansible's config, then common paths)"
)


def _add_set_arguments(parser) -> None:
    """The arguments of set and create, which differ only in what they do to a key that exists."""
    completion.mark_file(parser.add_argument("file", metavar="FILE", help="Whole-file vault YAML"))
    parser.add_argument(
        "key", metavar="KEY", help="Name or path of the key, such as db_password or aws.prod.key"
    )
    parser.add_argument(
        "value",
        metavar="VALUE",
        nargs="?",
        help="New string value (default: read stdin or prompt; use -- before a leading dash)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Check the file and key (and VALUE, if given) and say what would change, "
            "reading no stdin and writing nothing"
        ),
    )
    _add_json_result_option(parser)
    _add_vault_options(parser, _DEFAULT_PASSWORD_HELP)


def _build_argument_parser(json_errors: bool = False):
    """Build the pilfer CLI parser (commands: open, close, status, find-keys, get, set, create, update, delete, rekey, completion, agent-guide).

    json_errors makes every parser print a usage error as the --json error line.
    """
    parser = _Parser(
        prog="pilfer",
        description="Decrypt Ansible vault files in a project, edit them, then re-encrypt.",
        epilog=_TOP_EXAMPLES,
        notes=_TOP_NOTES,
        # argparse's default accepts any unique prefix, so `find-keys --file X`
        # was read as --files-with-matches. A typo must be a usage error.
        allow_abbrev=False,
    )

    def _parser_error(message: str) -> NoReturn:
        # set takes an optional positional. A token that starts with "-" is
        # reported by argparse as an unrecognized argument, and the message
        # quotes it. That is the secret, on stderr, which is what people paste
        # into tickets. Subparsers hand unrecognized arguments to this, the
        # top-level parser, so set needs no hook of its own.
        argv = getattr(parser, "_pilfer_argv", ())
        if not _VALUE_COMMANDS.isdisjoint(argv) and _hides_unrecognized_set_value(message):
            if parser.json_errors:
                _Parser.error(parser, "put -- before a value that starts with -")
            parser.exit(2, f"{parser.prog}: error: put -- before a value that starts with -\n")
        # An unrecognized option on a subcommand is reported by the top-level
        # parser; show the subcommand's usage, which is the one that helps.
        sub = subparsers.choices.get(argv[0]) if argv else None
        if sub is not None and message.startswith("unrecognized arguments"):
            sub.error(message)
        _Parser.error(parser, message)

    parser.error = _parser_error
    parser.add_argument(
        "--version", action="version", version=f"pilfer {__version__}", help="Show the version"
    )

    subparsers = parser.add_subparsers(
        dest="action", metavar="COMMAND", required=True, title="Commands"
    )
    # After add_subparsers: it builds each subcommand's prog from the parent's usage.
    parser.usage = "%(prog)s [--version] COMMAND [OPTIONS]"

    parser.json_errors = json_errors

    def command(name, summary, description, usage, examples, notes):
        sub = subparsers.add_parser(
            name,
            help=summary,
            description=description,
            usage=f"%(prog)s {usage}".rstrip(),
            epilog=examples,
            notes=notes,
            allow_abbrev=False,
        )
        sub.json_errors = json_errors
        return sub

    open_parser = command(
        "open",
        "Decrypt vault files for editing",
        "Decrypt the vault files in this tree for editing. Run 'pilfer close' when done.",
        "[OPTIONS]",
        _OPEN_EXAMPLES,
        _OPEN_NOTES,
    )
    open_parser.add_argument(
        "--include-encrypted-vars",
        action="store_true",
        help="Decrypt inline !vault values too",
    )
    _add_quiet_option(open_parser)
    _add_vault_options(open_parser, _DEFAULT_PASSWORD_HELP)

    close_parser = command(
        "close",
        "Re-encrypt what open decrypted",
        "Re-encrypt every file the open session decrypted.",
        "[OPTIONS]",
        _CLOSE_EXAMPLES,
        _CLOSE_NOTES,
    )
    close_parser.add_argument(
        "--confirm-delete",
        action="store_true",
        dest="confirm_delete",
        help="Accept deleted inline values (marker and secret line removed) and deleted vault files",
    )
    _add_vault_options(close_parser, "Password file or script; repeatable (what open used)")

    status_parser = command(
        "status",
        "Show whether a session is open",
        "Show whether a pilfer session is open and which files hold plaintext.",
        "[OPTIONS]",
        _STATUS_EXAMPLES,
        _STATUS_NOTES,
    )
    status_parser.add_argument(
        "--json",
        action="store_true",
        help="One JSON object: open, incomplete, orphaned, root, files, elsewhere",
    )

    find_parser = command(
        "find-keys",
        "Show which vault files hold a key",
        "Show which vault files hold a key. Prints paths and key names, never values.\n"
        "Whole-file vaults are read in memory, so this reveals key names they hide.",
        "[OPTIONS] [PATTERN ...]  (do not put an option between patterns)",
        _FIND_EXAMPLES,
        _FIND_NOTES,
    )
    find_parser.add_argument(
        "patterns",
        nargs="*",
        metavar="PATTERN",
        help="Key name to match; * and ? are wildcards (default: every key)",
    )
    find_parser.add_argument(
        "-E",
        "--regex",
        action="store_true",
        help="Treat patterns as regular expressions that match anywhere in the name",
    )
    find_parser.add_argument(
        "-i", "--ignore-case", action="store_true", help="Ignore case when matching"
    )
    find_parser.add_argument(
        "--path",
        action="store_true",
        help=(
            "Match the full key path (aws.prod.key) instead of the last name. "
            "Names with a dash or dot print and match as ['my-key']"
        ),
    )
    find_parser.add_argument(
        "--include-encrypted-vars",
        action="store_true",
        help="Also list keys whose value is an inline !vault value",
    )
    output = find_parser.add_argument_group("Output").add_mutually_exclusive_group()
    output.add_argument(
        "-l",
        "--files-with-matches",
        action="store_true",
        help="Print only the names of files with a match",
    )
    output.add_argument(
        "--json",
        action="store_true",
        help="One JSON object per line: file, key, path, kind, open, vault_id",
    )
    _add_vault_options(find_parser, _DEFAULT_PASSWORD_HELP)

    set_parser = command(
        "set",
        "Add a key, or replace its value if it exists",
        "Add or replace one key in a closed whole-file vault. No plaintext reaches disk.",
        "[OPTIONS] FILE KEY [VALUE]",
        _SET_EXAMPLES,
        _SET_NOTES,
    )
    _add_set_arguments(set_parser)

    create_parser = command(
        "create",
        "Add a key; refuse one that exists",
        "Add one new key to a closed whole-file vault. No plaintext reaches disk.",
        "[OPTIONS] FILE KEY [VALUE]",
        _CREATE_EXAMPLES,
        _CREATE_NOTES,
    )
    _add_set_arguments(create_parser)

    update_parser = command(
        "update",
        "Replace an existing key's value, wherever it lives",
        "Replace the value of an existing key in whichever vault file holds it.",
        "[OPTIONS] KEY [VALUE]",
        _UPDATE_EXAMPLES,
        _UPDATE_NOTES,
    )
    update_parser.add_argument(
        "key", metavar="KEY", help="Name or path of the key, such as aws.prod.secret_key"
    )
    update_parser.add_argument(
        "value",
        metavar="VALUE",
        nargs="?",
        help="New string value (default: read stdin or prompt; use -- before a leading dash)",
    )
    completion.mark_file(
        update_parser.add_argument(
            "--file", metavar="FILE", help="Only look in this vault file, to pick between several"
        )
    )
    update_parser.add_argument(
        "--include-encrypted-vars",
        action="store_true",
        help="Also replace inline !vault values, keeping each one's vault id",
    )
    update_parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Check the key path (and VALUE, if given) and say what would change, "
            "reading no stdin and writing nothing"
        ),
    )
    _add_json_result_option(update_parser)
    _add_vault_options(update_parser, _DEFAULT_PASSWORD_HELP)

    delete_parser = command(
        "delete",
        "Delete an existing key and its value, wherever it lives",
        "Delete one key and its value from whichever vault file holds it.",
        "[OPTIONS] KEY",
        _DELETE_EXAMPLES,
        _DELETE_NOTES,
    )
    delete_parser.add_argument(
        "key", metavar="KEY", help="Name or path of the key, such as aws.prod.secret_key"
    )
    completion.mark_file(
        delete_parser.add_argument(
            "--file", metavar="FILE", help="Only look in this vault file, to pick between several"
        )
    )
    delete_parser.add_argument(
        "--include-encrypted-vars",
        action="store_true",
        help="Also delete inline !vault values",
    )
    delete_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run every check and say what would be deleted, writing nothing",
    )
    delete_parser.add_argument(
        "--json",
        action="store_true",
        help="One JSON object: file, key, action, dry_run, comment_lines_above",
    )
    _add_vault_options(delete_parser, _DEFAULT_PASSWORD_HELP)

    get_parser = command(
        "get",
        "Print one value, for piping into a command",
        "Print the value of an existing key, found in whichever vault file holds it.",
        "[OPTIONS] KEY",
        _GET_EXAMPLES,
        _GET_NOTES,
    )
    get_parser.add_argument(
        "key", metavar="KEY", help="Name or path of the key, such as aws.prod.secret_key"
    )
    completion.mark_file(
        get_parser.add_argument(
            "--file", metavar="FILE", help="Only look in this vault file, to pick between several"
        )
    )
    get_parser.add_argument(
        "--include-encrypted-vars",
        action="store_true",
        help="Also read inline !vault values",
    )
    get_parser.add_argument(
        "--show",
        action="store_true",
        help="Allow printing to a terminal (adds a trailing newline there)",
    )
    _add_vault_options(get_parser, _DEFAULT_PASSWORD_HELP)

    rekey_parser = command(
        "rekey",
        "Change the vault password across the tree",
        "Change the vault password of every file and inline value in the tree.",
        "[OPTIONS]",
        _REKEY_EXAMPLES,
        _REKEY_NOTES,
    )
    old = rekey_parser.add_argument_group("Current password")
    completion.mark_file(
        old.add_argument(
            "--old-vault-password-file",
            action="append",
            default=[],
            dest="old_vault_password_files",
            metavar="FILE",
            type=_UNFRACK_PATH,
            help="Password file or script; repeatable (default: Ansible's config)",
        )
    )
    old.add_argument(
        "--old-vault-id",
        action="append",
        default=[],
        dest="old_vault_ids",
        metavar="ID",
        help="Vault identity, [label@]FILE or [label@]prompt; repeatable",
    )
    new = rekey_parser.add_argument_group("New password (one required)")
    new_group = new.add_mutually_exclusive_group(required=True)
    completion.mark_file(
        new_group.add_argument(
            "--new-vault-password-file",
            metavar="FILE",
            type=_UNFRACK_PATH,
            help="Password file or script",
        )
    )
    new_group.add_argument(
        "--new-vault-id",
        metavar="ID",
        help="Vault identity, [label@]FILE or [label@]prompt; a label relabels every value",
    )
    rekey_parser.add_argument(
        "--include-encrypted-vars",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Rekey inline !vault values too (default: on)",
    )
    rekey_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Check that everything decrypts and print the plan, writing nothing",
    )
    rekey_parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip the REKEY confirmation prompt",
    )
    rekey_parser.add_argument(
        "--rotate-password-file",
        action="store_true",
        help=(
            "After full success, move the old password file to *_old and write the "
            "new password at the old path"
        ),
    )
    _add_quiet_option(rekey_parser)

    completion_parser = command(
        "completion",
        "Print a shell completion script (bash, zsh)",
        "Print a shell completion script for you to save where your shell looks.",
        "[OPTIONS] [SHELL]",
        _COMPLETION_EXAMPLES,
        _COMPLETION_NOTES,
    )
    completion_parser.add_argument(
        "shell",
        metavar="SHELL",
        nargs="?",
        choices=("bash", "zsh"),
        help="bash or zsh (default: the shell in $SHELL)",
    )
    # Removed in 3.3; hidden so run_completion can name the replacement command.
    completion_parser.add_argument("--install", action="store_true", help=argparse.SUPPRESS)

    command(
        "agent-guide",
        "Print a SKILL.md that teaches AI coding agents to use pilfer",
        "Print the pilfer guide for AI coding agents, as an Agent Skills SKILL.md.",
        "",
        _AGENT_GUIDE_EXAMPLES,
        _AGENT_GUIDE_NOTES,
    )

    return parser


def _interrupted_hint(action: str) -> str:
    """What to do after ctrl-c, for the command that was running.

    Static per command: rekey may or may not have started writing, and a
    re-run is safe either way (files already on the new password are skipped).
    """
    if action in ("open", "close") and session_is_open():
        return " A session is still open: run 'pilfer close' to finish."
    if action == "rekey":
        return (
            " If rekey had started writing, re-run the same command to resume."
            " If <password file>_old now exists, the rotation finished."
        )
    return ""


def _run_agent_guide() -> int:
    """Print the packaged SKILL.md exactly as stored."""
    from importlib import resources

    guide = resources.files("pilfer").joinpath("agent_guide", "SKILL.md")
    sys.stdout.write(guide.read_text(encoding="utf-8"))
    return 0


def _silence_closed_pipe() -> None:
    """Point stdout and stderr at /dev/null so the flush at interpreter exit
    cannot raise again (that is the traceback and exit 120)."""
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(OSError, ValueError, AttributeError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())


def main(argv=None):
    """Main CLI entry point for pilfer"""
    try:
        try:
            return _main(argv)
        finally:
            # Flush here, not at interpreter exit: the tail of the output can
            # still be buffered when the reader goes away (and argparse --help
            # and --version write, then exit).
            if sys.stdout is not None:
                sys.stdout.flush()
    except BrokenPipeError:
        # `pilfer find-keys --json | head -n1`: the reader closed early. Exit as
        # a shell reports SIGPIPE (128 + 13).
        _silence_closed_pipe()
        return 141


def _main(argv=None):
    argv_list = list(argv) if argv is not None else sys.argv[1:]
    parser = _build_argument_parser(json_errors=_wants_json(argv_list))
    parser._pilfer_argv = argv_list  # type: ignore[attr-defined]
    _refuse_attached_short_option(argv_list)
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))

    try:
        if args.action == "status":
            return _run_status(args)
        if args.action in ("set", "create"):
            return _run_set(args)
        if args.action == "completion":
            return completion.run_completion(args, parser)
        if args.action == "agent-guide":
            return _run_agent_guide()
        if args.action == "find-keys":
            return find_keys.run_find_keys(args)
        if args.action == "get":
            return find_keys.run_get(args)
        if args.action == "update":
            return find_keys.run_update(args)
        if args.action == "delete":
            return find_keys.run_delete(args)
        with project_session_lock():
            if args.action == "open":
                print("🔓 Searching for and decrypting vault files...")
                opened = open_vault_files(
                    sources_from_args(args),
                    include_encrypted_vars=args.include_encrypted_vars,
                    announce_skips=not args.quiet,
                )
                if opened:
                    print(
                        "✅ All vault files decrypted. Edit as needed, "
                        "then run 'pilfer close' to re-encrypt."
                    )
            elif args.action == "close":
                print("🔒 Re-encrypting vault files...")
                modified_count = recrypt_vault_files(
                    sources_from_args(args), confirm_delete=args.confirm_delete
                )
                print(
                    f"✅ Vault files re-encrypted. "
                    f"{modified_count} modified files have been updated."
                )
            elif args.action == "rekey":
                print("🔐 Re-keying vault files...")
                new_file = args.new_vault_password_file
                count = rekey_vault_files(
                    VaultSources(
                        password_files=tuple(args.old_vault_password_files),
                        vault_ids=tuple(args.old_vault_ids),
                    ),
                    VaultSources(
                        password_files=(new_file,) if new_file else (),
                        vault_ids=(args.new_vault_id,) if args.new_vault_id else (),
                    ),
                    include_encrypted_vars=args.include_encrypted_vars,
                    dry_run=args.dry_run,
                    yes=args.yes,
                    rotate_password_file=args.rotate_password_file,
                    announce_skips=not args.quiet,
                )
                if not args.dry_run:
                    print(f"✅  Rekeyed {count} file(s).")
    except KeyboardInterrupt:
        # ctrl-c at a prompt, during a slow password script or part way through
        # a write. The finally blocks have already run; what open or close left
        # is kept for the next close, as after any other failure.
        print_failure(
            f"Interrupted.{_interrupted_hint(args.action)}",
            "interrupted",
            as_json=as_json,
            prefix="",
        )
        return EXIT_STATUS["interrupted"]
    except BrokenPipeError:
        raise  # main() handles it; it is not an "Error:" for the user
    except Exception as exc:
        # PilferError for refusals, OSError and anything else for the rest.
        # Blank line after per-file ⚠️ blocks; keep a plain Error: summary line.
        # The split is intentional: the mutating commands (open, close, rekey, set,
        # create, update, delete) have always printed "Error:", so scripts that match it keep working.
        # find-keys and status are newer read-only commands that print "pilfer:" (see
        # _run_status) and use exit 2 for errors, which this path does not.
        # The exit status comes from the failure code (EXIT_STATUS), so a script
        # can tell a missing password from a missing or ambiguous key.
        code = error_code(exc)
        files = exc.files if isinstance(exc, PilferError) else ()
        if not as_json:
            print(file=sys.stderr)
        print_failure(str(exc), code, files, as_json=as_json, prefix="Error: ")
        return EXIT_STATUS[code]
    return 0


def _run_status(args) -> int:
    """Report the open session from its list and artifacts. Reads only; no password, no lock."""
    try:
        report = _status_report()
    except Exception as exc:
        # find-keys' convention: 2 is an error, so a script can tell it from "no session".
        files = exc.files if isinstance(exc, PilferError) else ()
        print_failure(str(exc), error_code(exc), files, as_json=args.json, prefix="pilfer: ")
        return 2
    if args.json:
        print(json.dumps(report))
        return 0
    _print_status(report)
    return 0


def _status_report() -> dict:
    """The status of this directory: its session or the one above, and files left open elsewhere."""
    cwd = os.getcwd()
    refuse_planted_session_links()
    report = {
        "open": False,
        "incomplete": False,
        "orphaned": False,
        "root": None,
        "files": [],
        "elsewhere": [],
    }
    # The session here, else the nearest one above: a file in a subdirectory
    # of an open project still holds plaintext.
    root = cwd if session_is_open() else session_dir_above(os.path.dirname(cwd))
    listed: set[str] = set()
    if root is not None:
        # The session helpers read paths relative to the working directory.
        with in_directory(root):
            refuse_planted_session_links()
            entries = load_session()
            report["open"] = True
            report["root"] = os.getcwd()
            report["incomplete"] = session_is_incomplete(entries)
            listed = {os.path.abspath(entry["path"]) for entry in entries}
            if not report["incomplete"]:
                report["files"] = [
                    {
                        "file": os.path.relpath(os.path.abspath(entry["path"]), cwd),
                        "kind": entry.get("kind", "file"),
                    }
                    for entry in entries
                    if not never_opened(entry) and not backup_lost_but_encrypted(entry)
                ]
    for target in open_sidecar_targets():
        if target in listed:
            continue
        # The session that holds it is the nearest list above it. The governing
        # session's own list does not name it, so that is no owner.
        owner = session_dir_above(os.path.dirname(target))
        report["elsewhere"].append(
            {
                "file": os.path.relpath(target, cwd),
                "root": None if owner == report["root"] else owner,
            }
        )
    if root is None:
        # No list but backups: an open that was never closed (or whose list was
        # deleted). Saying "No session open." here would hide that the files
        # may still hold plaintext.
        report["orphaned"] = vault_dir_has_artifacts()
    # A sidecar nobody owns is orphaned too.
    if any(item["root"] is None for item in report["elsewhere"]):
        report["orphaned"] = True
    return report


def _plural(count: int, one: str, many: str) -> str:
    return one if count == 1 else many


def _print_status(report: dict) -> None:
    """The text view of _status_report."""
    cwd = os.getcwd()
    files = report["files"]
    printed = False
    if report["open"]:
        printed = True
        here = report["root"] == cwd
        where = "" if here else f" in {safe_text(rel_dir(report['root']))}"
        close = "'pilfer close'" if here else "'pilfer close' there"
        if report["incomplete"]:
            print(
                f"Session open{where}, but incomplete: open was interrupted before it "
                f"decrypted anything. Run {close} to clear it."
            )
        elif not files:
            print(f"Session open{where}: no files hold plaintext. Run {close} to clear it.")
        else:
            count = len(files)
            print(
                f"Session open{where}: {count} files hold plaintext. "
                f"Run {close} to re-encrypt them."
                if count > 1
                else f"Session open{where}: 1 file holds plaintext. Run {close} to re-encrypt it."
            )
            for item in files:
                kind = "whole-file" if item["kind"] == "file" else safe_text(str(item["kind"]))
                print(f"  {safe_text(item['file'])}  ({kind})")
    elsewhere = report["elsewhere"]
    ownerless = [item["file"] for item in elsewhere if item["root"] is None]
    # An ownerless sidecar gets its own recovery line below, which covers .vault/ too.
    if report["orphaned"] and not report["open"] and not ownerless:
        printed = True
        print(
            "No session list, but .vault/ holds backups from an open that was not "
            "closed; run 'pilfer open' for recovery steps."
        )
    roots = sorted({item["root"] for item in elsewhere if item["root"]})
    for root in roots:
        printed = True
        names = [item["file"] for item in elsewhere if item["root"] == root]
        print(
            f"Session open in {safe_text(rel_dir(root))}: {len(names)} "
            + _plural(
                len(names),
                "file under this directory holds plaintext.",
                "files under this directory hold plaintext.",
            )
            + " Run 'pilfer close' there."
        )
        for name in names:
            print(f"  {safe_text(name)}")
    if ownerless:
        printed = True
        print(
            "No session list, but "
            + (
                "1 file was left open (a .pilfer-open file sits beside it)"
                if len(ownerless) == 1
                else f"{len(ownerless)} files were left open (a .pilfer-open file sits beside each)"
            )
            + "; run 'pilfer open' for recovery steps."
        )
        for name in ownerless:
            print(f"  {safe_text(name)}")
    if not printed:
        print("No session open.")


# set_keys reports past tense; a dry run says what the real run would do.
_DRY_VERBS = {"added": "add", "updated": "update"}


def _run_set(args) -> int:
    """pilfer set, and pilfer create, which refuses a key that exists."""
    replace = args.action != "create"
    value = args.value
    warn_value_on_argv(args)
    # Before the password loads: a mistyped path should not cost a prompt or a
    # script run, and should name the vault, not its x.yml.pilfer-lock sibling.
    if not os.path.isfile(args.file):
        raise PilferError(
            f"Vault file does not exist or is not a regular file: {args.file}", files=[args.file]
        )
    # Loaded once: the check and the write both need it, and a password
    # script or prompt should run one time.
    vault = load_vault(sources_from_args(args))
    if args.dry_run:
        # Same checks as a real run, then stop: stdin is never read, so nothing
        # asks for one, and check_only never replaces the vault. A VALUE already
        # on the command line is checked as itself; otherwise the placeholder
        # stands in and the value is unchecked.
        actions = set_keys(
            args.file,
            {args.key: CHECK_PLACEHOLDER if value is None else value},
            vault,
            check_only=True,
            replace=replace,
        )
        action = actions[args.key]
        if args.json:
            record = result_record(args.file, args.key, action, True, value is not None)
            print(json.dumps(record))
        elif action == "unchanged":  # only possible with a VALUE that is already stored
            print(f"unchanged {safe_text(args.key)} in {safe_text(args.file)}")
        else:
            print(f"would {_DRY_VERBS[action]} {safe_text(args.key)} in {safe_text(args.file)}")
        if value is None and not args.json:
            print(DRY_RUN_UNCHECKED)
        warn_unused_sources(vault, safe_text(args.file))
        return 0
    if value is None:
        # Refuse before asking for the secret, not after someone has pasted it.
        set_keys(args.file, {args.key: CHECK_PLACEHOLDER}, vault, check_only=True, replace=replace)
        value = read_value(args.key)
    actions = set_keys(args.file, {args.key: value}, vault, replace=replace)
    if args.json:
        print(json.dumps(result_record(args.file, args.key, actions[args.key], False, True)))
    else:
        print(f"{actions[args.key]} {safe_text(args.key)} in {safe_text(args.file)}")
    warn_unused_sources(vault, safe_text(args.file))
    return 0


if __name__ == "__main__":
    sys.exit(main())
