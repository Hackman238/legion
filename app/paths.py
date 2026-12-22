import getpass
import logging
import os
import re
import tempfile
from typing import Optional


_DEFAULT_LEGION_HOME = "~/.local/share/legion"
_warned_fallback_home = False
log = logging.getLogger(__name__)


def get_legion_install_dir() -> str:
    """The directory holding legion.py, scripts/ and wordlists/.

    Shipped actions name bundled files relatively (`./scripts/smbenum.sh`, `./wordlists/...`), so tool
    processes run from here; otherwise they only work when Legion happens to be started from its own directory
    (the packaged launchers do that, an MCP client starting `legion.py --mcp-server` by absolute path does not).
    """
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


_BUNDLED_REFERENCE = re.compile(r"""(?:^|[\s"'(=;&|])(?:\./)?((?:scripts|wordlists)/[^\s"'();&|<>]+)""")
_BUNDLED_MODULE = re.compile(r"""\s-m\s+["']?app\.""")


def tool_working_directory(command: str) -> Optional[str]:
    """Where a tool command should run: the install directory if it names bundled files, else unchanged (None).

    Only commands that run a Legion module (`python3 -m app.shodan_probe`) or name a file Legion ships under
    `scripts/` or `wordlists/` need the install directory. Everything else, in particular a scan carrying the
    operator's own arguments (`-iL targets.txt`, `-w wordlists/mine.txt`), keeps the directory Legion was started
    from, so relative paths the operator typed still resolve there.
    """
    text = str(command or "")
    install_dir = get_legion_install_dir()
    if _BUNDLED_MODULE.search(text):
        return install_dir
    for reference in _BUNDLED_REFERENCE.findall(text):
        # `wordlist.txt:FUZZ` is ffuf's way of naming a keyword
        if any(os.path.exists(os.path.join(install_dir, name)) for name in (reference, reference.split(":", 1)[0])):
            return install_dir
    return None


def _current_user_token() -> str:
    try:
        raw = str(getpass.getuser() or "").strip()
    except Exception:
        raw = ""
    if not raw and hasattr(os, "getuid"):
        raw = f"uid-{os.getuid()}"
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", raw or "user").strip(".-")
    return cleaned or "user"


def _fallback_legion_home() -> str:
    return os.path.abspath(os.path.join(tempfile.gettempdir(), "legion-home", _current_user_token()))


def _is_writable_directory(path: str) -> bool:
    candidate = os.path.abspath(os.path.expanduser(str(path or "").strip()))
    if not candidate:
        return False
    try:
        os.makedirs(candidate, exist_ok=True)
    except OSError:
        return False
    try:
        fd, probe_path = tempfile.mkstemp(prefix=".legion-write-", dir=candidate)
    except OSError:
        return False
    try:
        os.close(fd)
    finally:
        try:
            os.unlink(probe_path)
        except OSError:
            pass
    return True


def get_legion_home() -> str:
    override = str(os.environ.get("LEGION_HOME", "") or "").strip()
    base = override if override else _DEFAULT_LEGION_HOME
    resolved = os.path.abspath(os.path.expanduser(base))
    if override or _is_writable_directory(resolved):
        return resolved

    fallback = _fallback_legion_home()
    global _warned_fallback_home
    if not _warned_fallback_home:
        log.warning(
            "Default Legion home '%s' is not writable; using fallback '%s'.",
            resolved,
            fallback,
        )
        _warned_fallback_home = True
    return fallback


def ensure_legion_home() -> str:
    base = get_legion_home()
    os.makedirs(base, exist_ok=True)
    return base


def get_legion_conf_path() -> str:
    return os.path.join(get_legion_home(), "legion.conf")


def get_legion_backup_dir() -> str:
    return os.path.join(get_legion_home(), "backup")


def get_legion_autosave_dir() -> str:
    return os.path.join(get_legion_home(), "autosave")


def get_scheduler_config_path(filename: Optional[str] = None) -> str:
    name = str(filename or "scheduler-ai.json").strip() or "scheduler-ai.json"
    return os.path.join(get_legion_home(), name)
