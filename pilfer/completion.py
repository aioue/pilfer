"""pilfer completion: print a bash or zsh completion script.

The script comes from shtab, which reads pilfer's argparse parser, so it
completes commands, options and file paths. It never completes key names:
that would mean decrypting every vault on each Tab.

pilfer prints the script and the user saves it. It writes nothing outside the
project: each shell finds completion files in a place only its own setup knows.
"""

import os

import shtab

from pilfer.errors import PilferError

SHELLS = ("bash", "zsh")
# Where each shell usually looks; shown in help and in the --install refusal.
SAVE_TO = {
    "bash": "~/.local/share/bash-completion/completions/pilfer",
    "zsh": "~/.zfunc/_pilfer",
}


def mark_file(action) -> None:
    """Have the completion script offer file paths for this argument."""
    action.complete = shtab.FILE


def _resolve_shell(name):
    shell = name or os.path.basename(os.environ.get("SHELL", ""))
    if shell not in SHELLS:
        which = f"'{shell}'" if shell else "your shell"
        raise PilferError(
            f"completion supports {' and '.join(SHELLS)}, not {which}. "
            "Name one: pilfer completion bash"
        )
    return shell


def run_completion(args, parser) -> int:
    shell = _resolve_shell(args.shell)
    if args.install:
        # --install wrote the script itself until 3.3. The flag stays hidden so
        # an old command line gets the replacement, not "unrecognized arguments".
        raise PilferError(
            "--install was removed. Save the script yourself: "
            f"pilfer completion {shell} > {SAVE_TO[shell]}"
        )
    # shell= names the completion dialect (bash or zsh); nothing runs a shell.
    print(shtab.complete(parser, shell=shell))  # nosec B604
    return 0
