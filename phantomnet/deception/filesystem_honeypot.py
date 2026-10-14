"""A fixed in-memory filesystem honeypot; never accesses virtual paths on disk."""

from pathlib import Path

from phantomnet.core.config import DEFAULT_CONFIG, PROJECT_ROOT, load_lab_config
from phantomnet.core.guard import check_and_audit
from phantomnet.core.audit import write_audit_event


class InvalidVirtualPathError(ValueError):
    """The path is not a safe virtual absolute path."""


class VirtualPathNotFoundError(FileNotFoundError):
    """The path does not exist in the virtual filesystem."""


class FilesystemAuditError(RuntimeError):
    """An operation could not be safely recorded in the audit log."""


DIRECTORIES = frozenset({
    "/",
    "/home",
    "/home/analyst",
    "/home/analyst/.ssh",
    "/opt",
    "/opt/phantomnet",
    "/var",
    "/var/log",
})

# Fictional in-memory artifacts only. These are not read from the host.
FILES = {
    "/home/analyst/README.txt": (
        "PHANTOMNET SYNTHETIC ENVIRONMENT\n"
        "All files here are fictional lab artifacts.\n"
    ),
    "/home/analyst/.ssh/authorized_keys": (
        "# DECOY ARTIFACT: synthetic placeholder, not a real key.\n"
        "ssh-ed25519 AAAA-SYNTHETIC-NOT-A-REAL-KEY phantomnet-decoy\n"
    ),
    "/opt/phantomnet/incident-notes.txt": (
        "SIMULATED INCIDENT NOTES\n"
        "This fictional file contains no real system information.\n"
    ),
    "/var/log/auth.log": (
        "Oct 14 09:12:03 decoy-host sshd[1420]: Failed password for decoy-user\n"
        "Oct 14 09:12:09 decoy-host sshd[1420]: Connection closed\n"
    ),
}


class FilesystemHoneypot:
    """List and read a fixed virtual tree behind PhantomNet's safety guard.

    A denied operation returns None. Invalid or missing paths raise explicit
    exceptions. The only disk writes are to the configured audit log.
    """

    def __init__(self, *, config_path=DEFAULT_CONFIG, log_path=None):
        self.config_path = config_path
        self.log_path = Path(log_path) if log_path is not None else None

    def list_directory(self, path: str, *, target_is_configured: bool):
        authorized, audit_path = self._authorize(target_is_configured)
        if not authorized or audit_path is None:
            return None

        try:
            virtual_path = self._normalize_path(path)
        except InvalidVirtualPathError as exc:
            self._record(audit_path, "list", path, "denied", str(exc))
            raise

        if virtual_path not in DIRECTORIES:
            if virtual_path in FILES:
                reason = "requested path is a file, not a directory"
                self._record(audit_path, "list", virtual_path, "denied", reason)
                raise NotADirectoryError(virtual_path)
            self._record(
                audit_path, "list", virtual_path, "denied",
                "virtual path does not exist",
            )
            raise VirtualPathNotFoundError(virtual_path)

        prefix = "/" if virtual_path == "/" else virtual_path + "/"
        children = {}
        for candidate in set(DIRECTORIES).union(FILES):
            if candidate == virtual_path or not candidate.startswith(prefix):
                continue
            remainder = candidate[len(prefix):]
            if not remainder:
                continue
            name = remainder.split("/", 1)[0]
            child_path = prefix + name
            is_directory = "/" in remainder or child_path in DIRECTORIES
            children[name] = children.get(name, False) or is_directory

        result = sorted(
            name + ("/" if is_dir else "")
            for name, is_dir in children.items()
        )
        self._record(audit_path, "list", virtual_path, "succeeded", None)
        return result

    def read_file(self, path: str, *, target_is_configured: bool):
        authorized, audit_path = self._authorize(target_is_configured)
        if not authorized or audit_path is None:
            return None

        try:
            virtual_path = self._normalize_path(path)
        except InvalidVirtualPathError as exc:
            self._record(audit_path, "read", path, "denied", str(exc))
            raise

        if virtual_path in DIRECTORIES:
            self._record(
                audit_path, "read", virtual_path, "denied",
                "requested path is a directory, not a file",
            )
            raise IsADirectoryError(virtual_path)

        if virtual_path not in FILES:
            self._record(
                audit_path, "read", virtual_path, "denied",
                "virtual path does not exist",
            )
            raise VirtualPathNotFoundError(virtual_path)

        content = FILES[virtual_path]
        self._record(audit_path, "read", virtual_path, "succeeded", None)
        return content

    def _authorize(self, target_is_configured: bool):
        try:
            config = load_lab_config(self.config_path)
        except (OSError, ValueError, TypeError, KeyError):
            return False, None

        audit_path = (
            self.log_path
            if self.log_path is not None
            else PROJECT_ROOT / config["audit"]["log_path"]
        )
        allowed = check_and_audit(
            target_is_configured=target_is_configured,
            action="observe",
            config_path=self.config_path,
            log_path=audit_path,
            validated_config=config,
        )
        return allowed, audit_path

    @staticmethod
    def _normalize_path(path: str) -> str:
        if (
            not isinstance(path, str)
            or not path
            or len(path) > 512
            or not path.startswith("/")
            or "\x00" in path
            or "\\" in path
        ):
            raise InvalidVirtualPathError(
                "path must be a safe virtual absolute path"
            )

        parts = path.split("/")
        if any(part in {".", ".."} for part in parts):
            raise InvalidVirtualPathError(
                "dot segments and path traversal are not allowed"
            )

        clean = [part for part in parts if part]
        return "/" + "/".join(clean) if clean else "/"

    @staticmethod
    def _record(audit_path, operation, path, status, reason):
        safe_path = (
            path[:256] if isinstance(path, str)
            else f"<invalid-type:{type(path).__name__}>"
        )
        details = {
            "operation": operation,
            "path": safe_path,
            "status": status,
        }
        if reason:
            details["reason"] = reason[:256]

        try:
            write_audit_event("filesystem_access", details, audit_path)
        except (OSError, ValueError, TypeError) as exc:
            raise FilesystemAuditError(
                "Filesystem result withheld because it could not be audited"
            ) from exc
