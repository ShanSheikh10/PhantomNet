import shlex
import uuid
from pathlib import Path
from app.database import store
from app.filesystem import virtual_fs
from app.llm.generator import _normalize_virtual_path
from app.security import llm_sanitizer

PROMPT_USER = "user"
PROMPT_HOST = "asterion-corp"
SUPPORTED_COMMANDS = {"help", "?", "pwd", "whoami", "clear", "exit", "ls", "cd", "cat", "id", "uname", "hostname", "env", "ps", "find", "grep", "head", "tail", "history"}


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

    # Initialize session-specific overlay for virtual file tampering
    if "overlay" not in state:
        state["overlay"] = {"files": {}, "dirs": set(), "history": []}

    overlay = state["overlay"]

    # Add to history (for history command)
    if cmd not in {"history", "clear", "exit"}:
        overlay["history"].append(command)
        # Keep last 1000 commands
        if len(overlay["history"]) > 1000:
            overlay["history"] = overlay["history"][-1000:]

    try:
        if cmd in {"help", "?"}:
            return "Supported commands: ls [path], cd [path], pwd, cat <file>, whoami, clear, exit, help, id, uname, hostname, env, ps, find, grep, head, tail, history"

        if cmd == "pwd":
            return cwd

        if cmd == "whoami":
            return PROMPT_USER

        if cmd == "clear":
            return "__CLEAR__"

        if cmd == "exit":
            state["closed"] = True
            return "Session closed."

        if cmd == "id":
            return "uid=1000(user) gid=1000(user) groups=1000(user),27(sudo),1001(asterion)"

        if cmd == "uname":
            if params and params[0] == "-a":
                return "Linux asterion-corp 6.8.0-azure #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux"
            return "Linux"

        if cmd == "hostname":
            return "asterion-corp"

        if cmd == "env":
            env_vars = {
                "HOME": "/home/user",
                "USER": "user",
                "SHELL": "/bin/bash",
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "LANG": "en_US.UTF-8",
                "TERM": "xterm-256color",
                "ASTERION_ORG": "asterion-systems",
                "ASTERION_DC": "blr-dc-01",
            }
            return "\n".join(f"{k}={v}" for k, v in sorted(env_vars.items()))

        if cmd == "ps":
            return "  PID TTY          TIME CMD\n 1234 pts/0    00:00:00 bash\n 1256 pts/0    00:00:00 ps"

        if cmd == "find":
            # Simulated find - only traverses virtual filesystem
            if not params:
                return "find: missing argument"
            path_arg = params[0]
            try:
                target = _resolve(cwd, path_arg)
            except ValueError:
                return f"find: '{path_arg}': No such file or directory"

            # Check overlay first
            results = []
            for overlay_path in overlay["files"]:
                if overlay_path.startswith(target.rstrip("/") + "/") or overlay_path == target:
                    results.append(overlay_path)

            # Check virtual filesystem
            try:
                children = virtual_fs.list_dir(target)
                for child in children:
                    child_path = f"{target.rstrip('/')}/{child}"
                    results.append(child_path)
                    # Recurse into subdirectories
                    if not virtual_fs.is_regular_file(child_path):
                        sub_children = virtual_fs.list_dir(child_path)
                        for sub in sub_children:
                            results.append(f"{child_path}/{sub}")
            except Exception:
                pass

            return "\n".join(sorted(results)) if results else ""

        if cmd == "grep":
            # Simulated grep - only searches virtual file content
            if len(params) < 1:
                return "usage: grep <pattern> [file...]"
            pattern = params[0]
            file_args = params[1:] if len(params) > 1 else []

            if not file_args:
                return "grep: no files specified"

            results = []
            for file_arg in file_args:
                try:
                    target = _resolve(cwd, file_arg)
                except ValueError:
                    results.append(f"grep: {file_arg}: No such file or directory")
                    continue

                # Check overlay first
                if target in overlay["files"]:
                    content = overlay["files"][target]
                else:
                    try:
                        content = virtual_fs.read_file(target)
                    except Exception:
                        results.append(f"grep: {file_arg}: No such file or directory")
                        continue

                for i, line in enumerate(content.splitlines(), 1):
                    if pattern.lower() in line.lower():
                        results.append(f"{file_arg}:{i}:{line}")

            return "\n".join(results)

        if cmd == "head":
            if len(params) < 1:
                return "usage: head <file>"
            file_arg = params[0]
            try:
                target = _resolve(cwd, file_arg)
            except ValueError:
                return f"head: cannot open '{file_arg}' for reading: No such file or directory"

            # Check overlay first
            if target in overlay["files"]:
                content = overlay["files"][target]
            else:
                try:
                    content = virtual_fs.read_file(target)
                except Exception:
                    return f"head: cannot open '{file_arg}' for reading: No such file or directory"

            lines = content.splitlines()[:10]
            return "\n".join(lines)

        if cmd == "tail":
            if len(params) < 1:
                return "usage: tail <file>"
            file_arg = params[0]
            try:
                target = _resolve(cwd, file_arg)
            except ValueError:
                return f"tail: cannot open '{file_arg}' for reading: No such file or directory"

            # Check overlay first
            if target in overlay["files"]:
                content = overlay["files"][target]
            else:
                try:
                    content = virtual_fs.read_file(target)
                except Exception:
                    return f"tail: cannot open '{file_arg}' for reading: No such file or directory"

            lines = content.splitlines()[-10:]
            return "\n".join(lines)

        if cmd == "history":
            history_list = overlay["history"]
            if not history_list:
                return ""
            return "\n".join(f"  {i+1}  {cmd}" for i, cmd in enumerate(history_list))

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
                # Add overlay files/dirs
                for overlay_path in overlay["files"]:
                    if overlay_path.startswith(target.rstrip("/") + "/") and "/" not in overlay_path[len(target.rstrip("/"))+1:]:
                        name = overlay_path.split("/")[-1]
                        if name not in names:
                            names.append(name)
                for overlay_dir in overlay["dirs"]:
                    if overlay_dir.startswith(target.rstrip("/") + "/") and "/" not in overlay_dir[len(target.rstrip("/"))+1:]:
                        name = overlay_dir.split("/")[-1]
                        if name not in names:
                            names.append(name)
                return "\n".join(sorted(names)) if names else "(empty directory)"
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

            # Check overlay dirs
            if target in overlay["dirs"] or any(d.startswith(target + "/") for d in overlay["dirs"]):
                state["cwd"] = target
                return ""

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

            # Check overlay first
            if target in overlay["files"]:
                return overlay["files"][target]

            try:
                return virtual_fs.read_file(target)
            except IsADirectoryError:
                return f"cat: {target_arg}: Is a directory"
            except (ValueError, OSError, RuntimeError):
                return f"cat: {target_arg}: No such file or directory"

        # Virtual file tampering commands (simulated only - session-scoped overlay)
        if cmd == "touch":
            if not params:
                return "touch: missing file operand"
            results = []
            for target_arg in params:
                try:
                    target = _resolve(cwd, target_arg)
                except ValueError:
                    results.append(f"touch: cannot touch '{target_arg}': No such file or directory")
                    continue
                # Check if it's a directory
                if target in overlay["dirs"] or virtual_fs.is_directory(target):
                    results.append(f"touch: cannot touch '{target_arg}': Is a directory")
                    continue
                # Create empty file in overlay
                overlay["files"][target] = ""
                results.append(f"[SIMULATED] touch: created '{target_arg}'")
            return "\n".join(results)

        if cmd == "mkdir":
            if not params:
                return "mkdir: missing operand"
            results = []
            for target_arg in params:
                try:
                    target = _resolve(cwd, target_arg)
                except ValueError:
                    results.append(f"mkdir: cannot create directory '{target_arg}': No such file or directory")
                    continue
                # Check if file exists
                if target in overlay["files"] or virtual_fs.is_regular_file(target):
                    results.append(f"mkdir: cannot create directory '{target_arg}': File exists")
                    continue
                # Create directory in overlay
                overlay["dirs"].add(target)
                # Also create parent dirs in overlay
                parts = target.strip("/").split("/")
                for i in range(1, len(parts)):
                    parent = "/" + "/".join(parts[:i])
                    overlay["dirs"].add(parent)
                results.append(f"[SIMULATED] mkdir: created directory '{target_arg}'")
            return "\n".join(results)

        if cmd == "rm":
            if not params:
                return "rm: missing operand"
            results = []
            for target_arg in params:
                try:
                    target = _resolve(cwd, target_arg)
                except ValueError:
                    results.append(f"rm: cannot remove '{target_arg}': No such file or directory")
                    continue
                # Check if directory
                if target in overlay["dirs"] or virtual_fs.is_directory(target):
                    results.append(f"rm: cannot remove '{target_arg}': Is a directory")
                    continue
                # Remove from overlay if exists
                if target in overlay["files"]:
                    del overlay["files"][target]
                    results.append(f"[SIMULATED] rm: removed '{target_arg}'")
                else:
                    results.append(f"[SIMULATED] rm: removed '{target_arg}' (virtual)")
            return "\n".join(results)

        if cmd == "echo":
            # Handle echo > file redirection
            if ">" in command:
                # Simple redirection parsing
                parts = command.split(">", 1)
                if len(parts) == 2:
                    echo_content = parts[0].replace("echo", "", 1).strip().strip('"\'')
                    file_target = parts[1].strip()
                    try:
                        target = _resolve(cwd, file_target)
                    except ValueError:
                        return f"bash: {file_target}: No such file or directory"
                    overlay["files"][target] = echo_content + "\n"
                    return f"[SIMULATED] echo: wrote to '{file_target}'"
            # Regular echo
            echo_content = " ".join(params)
            return echo_content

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
