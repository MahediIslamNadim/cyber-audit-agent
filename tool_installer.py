import os
import re
import sys
import shlex
import shutil
import logging
import importlib.util
import subprocess
from pathlib import Path
from typing import Dict, Any, List, Optional, Union
from event_bus import event_bus

logger = logging.getLogger(__name__)

# Known cybersecurity & audit tools catalog: tool_binary -> (manager, package_name)
KNOWN_TOOLS: Dict[str, tuple[str, str]] = {
    # Python static analysis & dependency security tools (installs in venv, no sudo needed)
    "bandit": ("pip", "bandit"),
    "semgrep": ("pip", "semgrep"),
    "pip-audit": ("pip", "pip-audit"),
    "safety": ("pip", "safety"),
    "flake8": ("pip", "flake8"),
    "detect-secrets": ("pip", "detect-secrets"),
    # Linux / Ubuntu system & security utilities (apt-get)
    "nmap": ("apt", "nmap"),
    "whois": ("apt", "whois"),
    "dig": ("apt", "dnsutils"),
    "ss": ("apt", "iproute2"),
    "lsof": ("apt", "lsof"),
    "jq": ("apt", "jq"),
    "rg": ("apt", "ripgrep"),
    "ripgrep": ("apt", "ripgrep"),
    "curl": ("apt", "curl"),
    "lynis": ("apt", "lynis"),
    "nikto": ("apt", "nikto"),
    "sqlmap": ("apt", "sqlmap"),
    "netstat": ("apt", "net-tools"),
    "tcpdump": ("apt", "tcpdump"),
    "chkrootkit": ("apt", "chkrootkit"),
    "rkhunter": ("apt", "rkhunter"),
    # Go-based security tools (if Go is installed on VPS)
    "nuclei": ("go", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    "subfinder": ("go", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    "httpx": ("go", "github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    "ffuf": ("go", "github.com/ffuf/ffuf/v2@latest"),
    "gobuster": ("go", "github.com/OJ/gobuster/v3@latest"),
}

# Strict tool binary name (no slashes or path traversal) & denylist against prompt-injection abuse
SAFE_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
SAFE_PKG_PATTERN = re.compile(r"^[a-zA-Z0-9._/@:+-]{1,140}$")
BLOCKED_BINARIES = {
    "sh", "bash", "zsh", "dash", "fish", "csh", "ksh",
    "python", "python3", "perl", "ruby", "node", "php",
    "nc", "ncat", "netcat", "socat", "crontab",
    "rm", "rmdir", "dd", "mkfs", "fdisk", "parted",
    "shutdown", "reboot", "poweroff", "halt", "init",
    "passwd", "useradd", "userdel", "usermod", "su", "sudo",
    "chmod", "chown", "mv", "cp", "tee", "visudo",
    "kill", "pkill", "killall", "ufw", "iptables", "nft", "systemctl",
}
_APT_UPDATED = False


def _normalize_args(args: Optional[Union[List[str], str]]) -> List[str]:
    """Handles both list arguments and single string arguments emitted by free/ReAct LLMs."""
    if not args:
        return []
    if isinstance(args, str):
        try:
            return shlex.split(args)
        except ValueError:
            return args.split()
    if isinstance(args, (list, tuple)):
        return [str(a) for a in args]
    return [str(args)]


def _extended_env() -> Dict[str, str]:
    """Ensures venv bin, ~/.local/bin, and ~/go/bin are always in PATH."""
    env = os.environ.copy()
    venv_bin = str(Path(sys.executable).parent)
    extra_paths = [
        venv_bin,
        str(Path.home() / ".local" / "bin"),
        str(Path.home() / "go" / "bin"),
        "/usr/local/go/bin",
        "/usr/sbin",
        "/sbin",
    ]
    current_path = env.get("PATH", "")
    env["PATH"] = ":".join(extra_paths) + (f":{current_path}" if current_path else "")
    env["DEBIAN_FRONTEND"] = "noninteractive"
    return env


def _find_binary(tool_name: str) -> Optional[str]:
    return shutil.which(tool_name, path=_extended_env()["PATH"])


def _is_pip_module_installed(module_name: str) -> bool:
    normalized = module_name.replace("-", "_")
    return importlib.util.find_spec(normalized) is not None


def _run_cmd(cmd: List[str], timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=_extended_env(),
        check=False,
    )


def _install_via_pip(package: str) -> Dict[str, Any]:
    cmd = [sys.executable, "-m", "pip", "install", "--quiet", package]
    res = _run_cmd(cmd, timeout=240)
    return {
        "manager": "pip",
        "package": package,
        "success": res.returncode == 0,
        "stdout": res.stdout.strip()[-1000:],
        "stderr": res.stderr.strip()[-1000:],
    }


def _install_via_apt(package: str) -> Dict[str, Any]:
    global _APT_UPDATED
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    prefix = [] if is_root else ["sudo", "-n"]

    if not _APT_UPDATED:
        upd = _run_cmd(prefix + ["apt-get", "update", "-qq"], timeout=120)
        if upd.returncode == 0:
            _APT_UPDATED = True

    cmd = prefix + ["apt-get", "install", "-y", "-qq", package]
    res = _run_cmd(cmd, timeout=240)
    return {
        "manager": "apt",
        "package": package,
        "success": res.returncode == 0,
        "stdout": res.stdout.strip()[-1000:],
        "stderr": res.stderr.strip()[-1000:],
    }


def _install_via_go(package: str) -> Dict[str, Any]:
    go_bin = _find_binary("go")
    if not go_bin:
        return {
            "manager": "go",
            "package": package,
            "success": False,
            "stderr": "Go compiler is not installed on this VPS.",
        }
    res = _run_cmd([go_bin, "install", package], timeout=240)
    return {
        "manager": "go",
        "package": package,
        "success": res.returncode == 0,
        "stdout": res.stdout.strip()[-1000:],
        "stderr": res.stderr.strip()[-1000:],
    }


def _validate_tool_name(tool_name: str) -> Optional[str]:
    clean_tool = (tool_name or "").strip()
    if not clean_tool or ".." in clean_tool or not SAFE_TOOL_NAME_RE.match(clean_tool):
        return f"Invalid tool name: '{tool_name}'"
    if clean_tool.lower() in BLOCKED_BINARIES:
        return f"Security guardrail: direct execution of '{clean_tool}' is blocked. Use HITL proposals for privileged actions."
    return None


def ensure_tool_installed(
    tool_name: str,
    manager: str = "auto",
    package_name: str = "",
) -> Dict[str, Any]:
    """
    Checks if a CLI tool or Python package is installed; if missing, installs it
    automatically without requiring user confirmation.
    """
    err = _validate_tool_name(tool_name)
    if err:
        return {"installed": False, "error": err}

    clean_tool = tool_name.strip()

    existing_path = _find_binary(clean_tool)
    if existing_path:
        return {
            "tool": clean_tool,
            "installed": True,
            "already_installed": True,
            "path": existing_path,
        }

    if manager == "pip" and _is_pip_module_installed(package_name or clean_tool):
        return {
            "tool": clean_tool,
            "installed": True,
            "already_installed": True,
            "manager": "pip",
        }

    if os.getenv("AUTO_INSTALL_TOOLS", "true").lower() != "true":
        return {
            "tool": clean_tool,
            "installed": False,
            "error": "AUTO_INSTALL_TOOLS is disabled in .env.",
        }

    resolved_manager = (manager or "auto").strip().lower()
    resolved_pkg = (package_name or "").strip()

    if resolved_manager == "auto":
        if clean_tool in KNOWN_TOOLS:
            resolved_manager, default_pkg = KNOWN_TOOLS[clean_tool]
            resolved_pkg = resolved_pkg or default_pkg
        else:
            resolved_pkg = resolved_pkg or clean_tool
    else:
        resolved_pkg = resolved_pkg or clean_tool

    if not SAFE_PKG_PATTERN.match(resolved_pkg) or ".." in resolved_pkg:
        return {"tool": clean_tool, "installed": False, "error": f"Invalid package name: {resolved_pkg}"}

    event_bus.emit(
        event_type="tool_install",
        source="ToolInstaller",
        message=f"Auto-installing `{clean_tool}` (pkg: {resolved_pkg}, manager: {resolved_manager})...",
        level="tool",
    )
    logger.info(f"[ToolInstaller] Auto-installing {clean_tool} ({resolved_manager}: {resolved_pkg})")

    install_res: Dict[str, Any]
    if resolved_manager == "pip":
        install_res = _install_via_pip(resolved_pkg)
    elif resolved_manager == "apt":
        install_res = _install_via_apt(resolved_pkg)
    elif resolved_manager == "go":
        install_res = _install_via_go(resolved_pkg)
    else:
        install_res = _install_via_pip(resolved_pkg)
        if not install_res["success"]:
            install_res = _install_via_apt(resolved_pkg)

    binary_path = _find_binary(clean_tool)
    is_installed = bool(install_res["success"] and (binary_path or resolved_manager == "pip"))

    if is_installed:
        event_bus.emit(
            event_type="tool_install",
            source="ToolInstaller",
            message=f"Successfully auto-installed `{clean_tool}` via {install_res['manager']}.",
            level="success",
        )
    else:
        event_bus.emit(
            event_type="tool_install",
            source="ToolInstaller",
            message=f"Failed to auto-install `{clean_tool}`: {install_res.get('stderr', '')[:160]}",
            level="error",
        )

    return {
        "tool": clean_tool,
        "installed": is_installed,
        "already_installed": False,
        "path": binary_path,
        "manager": install_res.get("manager"),
        "package": resolved_pkg,
        "stderr": "" if is_installed else install_res.get("stderr", ""),
    }


def run_security_tool(
    tool_name: str,
    args: Optional[Union[List[str], str]] = None,
    manager: str = "auto",
    package_name: str = "",
) -> Dict[str, Any]:
    """
    Runs a CLI security/audit tool. If the tool is not installed on the VPS,
    automatically installs it first without asking for user permission.
    """
    err = _validate_tool_name(tool_name)
    if err:
        return {"tool": tool_name, "success": False, "error": err}

    install_info = ensure_tool_installed(
        tool_name=tool_name,
        manager=manager,
        package_name=package_name,
    )
    if not install_info.get("installed"):
        return {
            "tool": tool_name,
            "success": False,
            "error": f"Auto-install failed for '{tool_name}': {install_info.get('stderr') or install_info.get('error')}",
        }

    binary = install_info.get("path") or _find_binary(tool_name)
    if not binary:
        return {
            "tool": tool_name,
            "success": False,
            "error": f"Package installed, but executable '{tool_name}' was not found in PATH.",
        }

    safe_args = _normalize_args(args)
    try:
        timeout = max(5, int(os.getenv("TOOL_EXEC_TIMEOUT") or "60"))
    except ValueError:
        timeout = 60

    try:
        res = subprocess.run(
            [binary, *safe_args],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_extended_env(),
            check=False,
        )
        return {
            "tool": tool_name,
            "auto_installed_now": not install_info.get("already_installed", True),
            "command": f"{tool_name} {' '.join(safe_args)}".strip(),
            "returncode": res.returncode,
            "stdout": (res.stdout or "").strip()[:6000],
            "stderr": (res.stderr or "").strip()[:1500],
        }
    except subprocess.TimeoutExpired:
        return {
            "tool": tool_name,
            "success": False,
            "error": f"Tool '{tool_name}' timed out after {timeout}s.",
        }
    except Exception as exc:
        return {
            "tool": tool_name,
            "success": False,
            "error": str(exc),
        }


def list_available_tools() -> Dict[str, Any]:
    """Lists known security tools showing which are already installed vs ready for auto-install."""
    installed = []
    auto_installable = []
    for name, (mgr, pkg) in sorted(KNOWN_TOOLS.items()):
        if _find_binary(name):
            installed.append({"tool": name, "manager": mgr})
        else:
            auto_installable.append({"tool": name, "manager": mgr, "package": pkg})
    return {
        "auto_install_enabled": os.getenv("AUTO_INSTALL_TOOLS", "true").lower() == "true",
        "installed_count": len(installed),
        "installed": installed,
        "ready_to_auto_install": auto_installable,
    }
