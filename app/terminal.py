import shlex
import uuid
from pathlib import Path
from app.database import store
from app.filesystem import virtual_fs
from app.llm.generator import _normalize_virtual_path

PROMPT_USER = "user"
PROMPT_HOST = "asterion-corp"
SUPPORTED_COMMANDS = {"help", "?", "pwd", "whoami", "clear", "exit", "ls", "cd", "cat"}


def _resolve(cwd: str, target: str) -> str:
    target = target.strip()
    if not target or target == "~":
        return "/"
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

    if not args:
        return ""

    cmd, *params = args
    cwd = state.get("cwd", "/")

    try:
        if cmd in {"help", "?"}:
            return "Supported commands: ls [path], cd [path], pwd, cat <file>, whoami, clear, exit, help"

        if cmd == "pwd":
            return cwd

        if cmd == "whoami":
            return PROMPT_USER

        if cmd == "clear":
            return "__CLEAR__"

        if cmd == "exit":
            state["closed"] = True
            return "Session closed."

        if cmd == "ls":
            if params:
                target_arg = params[0]
                try:
                    target = _resolve(cwd, target_arg)
                except ValueError:
                    return f"ls: cannot access '{target_arg}': No such file or directory"
            else:
                target = cwd

            node = store.get_node(target)
            if node and node["type"] == "file":
                return Path(target).name

            try:
                names = virtual_fs.list_dir(target)
                return "\n".join(names) if names else "(empty directory)"
            except NotADirectoryError:
                return Path(target).name
            except Exception:
                return f"ls: cannot access '{params[0] if params else target}': No such file or directory"

        if cmd == "cd":
            if not params or params[0] in {"", "~"}:
                state["cwd"] = "/"
                return ""

            target_arg = params[0]

            if target_arg == ".":
                return ""

            if target_arg in {"..", "../"}:
                if cwd == "/":
                    state["cwd"] = "/"
                else:
                    parts = [p for p in cwd.strip("/").split("/") if p]
                    state["cwd"] = "/" + "/".join(parts[:-1]) if len(parts) > 1 else "/"
                return ""

            try:
                target = _resolve(cwd, target_arg)
            except ValueError:
                return f"bash: cd: {target_arg}: No such file or directory"

            node = store.get_node(target)
            if node and node["type"] == "file":
                return f"bash: cd: {target_arg}: Not a directory"

            try:
                virtual_fs.list_dir(target)
                state["cwd"] = target
                return ""
            except NotADirectoryError:
                return f"bash: cd: {target_arg}: Not a directory"
            except Exception:
                return f"bash: cd: {target_arg}: No such file or directory"

        if cmd == "cat":
            if len(params) != 1:
                return "usage: cat <file>"

            target_arg = params[0]
            if target_arg.endswith("/"):
                return f"cat: {target_arg}: Is a directory"

            try:
                target = _resolve(cwd, target_arg)
            except ValueError:
                return f"cat: {target_arg}: No such file or directory"

            node = store.get_node(target)
            if node and node["type"] == "dir":
                return f"cat: {target_arg}: Is a directory"

            try:
                return virtual_fs.read_file(target)
            except IsADirectoryError:
                return f"cat: {target_arg}: Is a directory"
            except (ValueError, OSError, RuntimeError):
                return f"cat: {target_arg}: No such file or directory"

        return f"bash: {cmd}: command not found"

    except (ValueError, OSError, RuntimeError) as exc:
        return f"phantomnet: {exc}"


def main():
    session_id = uuid.uuid4().hex[:12]
    state = {"cwd": "/", "closed": False}
    virtual_fs.seed_root()
    print("Asterion Systems internal shell (simulation only). Type 'help'.")
    while not state["closed"]:
        try:
            command = input(f"{PROMPT_USER}@{PROMPT_HOST}:{state['cwd']}$ ")
        except (EOFError, KeyboardInterrupt):
            print("\nSession closed.")
            break
        output = execute(command, state)
        store.log_event(session_id, command, state["cwd"], output)
        if output == "__CLEAR__":
            print("\033[2J\033[H", end="")
        elif output:
            print(output)


if __name__ == "__main__":
    main()
