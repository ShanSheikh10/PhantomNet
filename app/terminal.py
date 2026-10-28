import shlex
import uuid
from app.database.store import log_event
from app.filesystem.virtual_fs import list_dir, read_file, seed_root
from app.llm.generator import _normalize_virtual_path

PROMPT_USER = "user"
PROMPT_HOST = "asterion-corp"


def _resolve(cwd: str, target: str) -> str:
    if target.startswith("/"):
        candidate = target
    else:
        candidate = cwd.rstrip("/") + "/" + target
    return _normalize_virtual_path(candidate)


def execute(command: str, state: dict) -> str:
    command = command.strip()
    if not command:
        return ""
    try:
        args = shlex.split(command)
    except ValueError:
        return "bash: syntax error: unmatched quote"
    cmd, *params = args
    cwd = state["cwd"]

    try:
        if cmd in {"help", "?"}:
            return "Supported commands: ls [path], cd [path], pwd, cat <file>, whoami, clear, exit"
        if cmd == "pwd":
            return cwd
        if cmd == "whoami":
            return PROMPT_USER
        if cmd == "clear":
            return "__CLEAR__"
        if cmd == "ls":
            target = _resolve(cwd, params[0]) if params else cwd
            names = list_dir(target)
            return "\n".join(names) if names else "(empty directory)"
        if cmd == "cd":
            target = _resolve(cwd, params[0]) if params else "/"
            # A directory must be listed/known. Root is pre-seeded.
            if target != "/" and not target.rstrip("/").split("/")[-1]:
                return f"bash: cd: {target}: No such file or directory"
            list_dir(target)
            state["cwd"] = target
            return ""
        if cmd == "cat":
            if len(params) != 1:
                return "usage: cat <file>"
            target = _resolve(cwd, params[0])
            if target.endswith("/"):
                return f"cat: {params[0]}: Is a directory"
            return read_file(target)
        if cmd == "exit":
            state["closed"] = True
            return "Session closed."
        return f"bash: {cmd}: command not found"
    except (ValueError, OSError, RuntimeError) as exc:
        return f"phantomnet: {exc}"


def main():
    session_id = uuid.uuid4().hex[:12]
    state = {"cwd": "/", "closed": False}
    seed_root()
    print("Asterion Systems internal shell (simulation only). Type 'help'.")
    while not state["closed"]:
        try:
            command = input(f"{PROMPT_USER}@{PROMPT_HOST}:{state['cwd']}$ ")
        except (EOFError, KeyboardInterrupt):
            print("\nSession closed.")
            break
        output = execute(command, state)
        log_event(session_id, command, state["cwd"], output)
        if output == "__CLEAR__":
            print("\033[2J\033[H", end="")
        elif output:
            print(output)


if __name__ == "__main__":
    main()
