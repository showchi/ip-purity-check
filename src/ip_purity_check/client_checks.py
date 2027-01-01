"""用户按名称选择的单次本机客户端验证。默认检测、定时刷新和重算均不启动客户端。"""

from __future__ import annotations

import json
import os
import re
import secrets
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import ALL_TARGET_SERVICES, ClientCheck
from .system_proxy import SystemProxyConfig, system_proxy_no_proxy_entries

_TIMEOUT = 45
_MAX_OUTPUT_BYTES = 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024
_CLIENTS = {
    "codex": ("codex", "exec", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only",
              "--ignore-user-config", "--json"),
    "claude": ("claude", "--no-session-persistence", "--tools", "", "--strict-mcp-config",
               "--max-turns", "1", "--output-format", "json", "-p"),
    "gemini": ("gemini", "--output-format", "json", "-p"),
    "antigravity": ("agy", "--sandbox", "--print-timeout", "40s",
                    "--output-format", "json", "-p"),
}
_STATUSES = ("verified", "missing", "timeout", "failed", "unexpected", "unavailable")
_FAILURE_REASONS = (
    "invalid_flag",
    "auth_required",
    "quota_exceeded",
    "rate_limited",
    "network_error",
    "permission_denied",
)
_FAILURE_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("invalid_flag", re.compile(
        r"unknown flag|invalid value\b[^\n]{0,40}\bfor\s+--?[a-z0-9_-]+|invalid choice|unrecognized option"
        r"|flag provided but not defined|unknown option|unsupported [a-z0-9_-]*flag"
        r"|not a valid [a-z0-9_-]*mode|invalid [a-z0-9_-]*mode",
        re.IGNORECASE,
    )),
    ("auth_required", re.compile(
        r"not logged in|please (?:log|sign) in|login required|unauthorized|authentication required"
        r"|invalid api key|missing api key|api key .*not found|no credentials|unauthenticated"
        r"|(?:http(?:/[0-9.]+)?|status|code|error)\D{0,12}401\b",
        re.IGNORECASE,
    )),
    ("quota_exceeded", re.compile(
        r"insufficient[ _]?(?:credits|quota|balance)|quota exceeded|credit balance|out of credits"
        r"|billing (?:error|issue|limit|required|inactive|account)",
        re.IGNORECASE,
    )),
    ("rate_limited", re.compile(
        r"rate[ _-]?limit|too many requests|(?:http(?:/[0-9.]+)?|status|code|error)\D{0,12}429\b",
        re.IGNORECASE,
    )),
    ("network_error", re.compile(
        r"could not resolve|connection refused|network is unreachable|econnrefused|enotfound|etimedout"
        r"|tls handshake|ssl certificate|failed to connect|proxy error|connect error|timed out",
        re.IGNORECASE,
    )),
    ("permission_denied", re.compile(
        r"permission denied|sandbox .*denied|access denied|forbidden"
        r"|(?:http(?:/[0-9.]+)?|status|code|error)\D{0,12}403\b",
        re.IGNORECASE,
    )),
)
_DESKTOP_APPS: Dict[str, Tuple[str, ...]] = {
    "codex": ("ChatGPT.app", "Codex.app"),
    "claude": ("Claude.app",),
    "gemini": (),
    "antigravity": ("Antigravity.app",),
}
_MAX_NVM_VERSIONS = 16


def parse_client_checks(raw: Any) -> Dict[str, ClientCheck]:
    """只保留结构化结果。JSON 输入不能提供命令、提示词、参数或执行授权。"""
    if not isinstance(raw, dict):
        raise ValueError("client_checks 必须为对象")
    result = {}
    for name, row in raw.items():
        if name not in ALL_TARGET_SERVICES or not isinstance(row, dict):
            raise ValueError("client_checks 服务或字段不合法")
        keys = set(row)
        if not ({"status", "elapsed_ms"} <= keys <= {"status", "elapsed_ms", "reason"}):
            raise ValueError("client_checks 服务或字段不合法")
        ms = row["elapsed_ms"]
        reason = row.get("reason")
        if row["status"] not in _STATUSES or type(ms) is not int or not 0 <= ms <= 2**31 - 1:
            raise ValueError("客户端验证结果不合法")
        if reason is not None and (row["status"] != "failed" or reason not in _FAILURE_REASONS):
            raise ValueError("客户端验证结果不合法")
        result[name] = ClientCheck(row["status"], ms, reason=reason)
    return result


def _classify_failure_reason(raw_stderr: bytes) -> Optional[str]:
    """仅从有界 stderr 提取脱敏分类码，不返回或持久化任何原始输出。"""
    if not raw_stderr:
        return None
    text = raw_stderr.decode("utf-8", errors="ignore")
    for code, pattern in _FAILURE_PATTERNS:
        if pattern.search(text):
            return code
    return None


def _matches(name: str, raw: bytes, expected: str) -> bool:
    """只有完整成功信封中的最终回答匹配本轮随机短串才算业务验证通过。"""
    try:
        if name == "codex":
            message = None
            completed = False
            started = False
            for line in raw.splitlines():
                if not line.strip():
                    continue
                event = json.loads(line)
                if (not isinstance(event, dict) or event.get("error") is not None
                        or event.get("type") in ("error", "turn.failed", "item.failed")):
                    return False
                if event.get("type") == "turn.started":
                    if started or completed or message is not None:
                        return False
                    started = True
                item = event.get("item")
                if event.get("type") == "item.completed" and isinstance(item, dict) and item.get("type") == "agent_message":
                    if completed:
                        return False
                    message = item.get("text")
                if event.get("type") == "turn.completed":
                    if completed:
                        return False
                    completed = True
            return completed and isinstance(message, str) and message.strip() == expected
        result = json.loads(raw)
        if (not isinstance(result, dict) or result.get("error") is not None or result.get("is_error", False) is not False
                or result.get("status", "SUCCESS") not in ("SUCCESS", "success")):
            return False
        if name == "claude" and (result.get("type") != "result" or result.get("subtype") != "success"):
            return False
        if name == "antigravity" and result.get("status") != "SUCCESS":
            return False
        answer = result.get("result" if name == "claude" else "response")
        return isinstance(answer, str) and answer.strip() == expected
    except (ValueError, RecursionError):
        return False


def _nvm_version_sort_key(entry: Path) -> Tuple[int, int, int, int, str]:
    match = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", entry.name)
    if not match:
        return (0, 0, 0, 0, entry.name)
    return (1, int(match.group(1)), int(match.group(2)), int(match.group(3)), entry.name)


def _standard_cli_dirs() -> List[Tuple[str, str]]:
    """补齐 Finder / 登录项启动 GUI 时常见但不在默认 PATH 内的 CLI 安装目录。"""
    if os.name != "posix":
        return []
    home = Path.home()
    candidates: List[Tuple[str, str]] = [
        ("homebrew", "/opt/homebrew/bin"),
        ("usr-local", "/usr/local/bin"),
        ("local-bin", str(home / ".local" / "bin")),
        ("npm-global", str(home / ".npm-global" / "bin")),
        ("volta", str(home / ".volta" / "bin")),
        ("asdf", str(home / ".asdf" / "shims")),
        ("mise", str(home / ".mise" / "shims")),
        ("bun", str(home / ".bun" / "bin")),
        ("antigravity", str(home / ".antigravity" / "antigravity" / "bin")),
    ]
    nvm_dir = home / ".nvm" / "versions" / "node"
    try:
        if nvm_dir.is_dir():
            versions = sorted(
                (entry for entry in nvm_dir.iterdir() if entry.is_dir()),
                key=_nvm_version_sort_key,
                reverse=True,
            )[:_MAX_NVM_VERSIONS]
            for entry in versions:
                candidates.append(("nvm", str(entry / "bin")))
    except OSError:
        pass
    return [(label, directory) for label, directory in candidates if os.path.isabs(directory) and os.path.isdir(directory)]


def _resolve_client_with_source(binary: str) -> Tuple[str, str, str, str]:
    cwd = Path.cwd().resolve()
    home = Path.home().resolve()
    root = next((directory for directory in (cwd, *cwd.parents) if (directory / ".git").exists()), cwd)

    def outside_project(candidate: str, *, is_dir: bool = False) -> bool:
        try:
            resolved = Path(candidate).resolve()
        except (OSError, RuntimeError):
            return False
        if root == home or root.parent == root:
            if cwd != root:
                return resolved != root and resolved != cwd and cwd not in resolved.parents
            if is_dir:
                return resolved not in (root, cwd)
            return resolved not in (root, cwd) and resolved.parent != cwd
        return resolved != root and root not in resolved.parents

    labeled_dirs: List[Tuple[str, str]] = []
    seen_dirs = set()

    def add_dir(label: str, directory: str) -> None:
        if not os.path.isabs(directory) or not outside_project(directory, is_dir=True):
            return
        norm = os.path.normpath(directory)
        if norm in seen_dirs:
            return
        seen_dirs.add(norm)
        labeled_dirs.append((label, directory))

    for directory in os.get_exec_path():
        add_dir("path", directory)
    for label, directory in _standard_cli_dirs():
        add_dir(label, directory)

    # 给子进程提供完整安全 PATH，确保 nvm/npm 安装的 #!/usr/bin/env node 脚本可找到解释器。
    exec_path = os.pathsep.join(directory for _, directory in labeled_dirs)
    temp_root = next((p for p in (tempfile.gettempdir(), "/private/tmp", "/tmp")
                      if os.path.isabs(p) and os.path.isdir(p) and outside_project(p, is_dir=True)), "")
    if not temp_root:
        raise OSError("没有可用的工作区外临时目录")
    for label, directory in labeled_dirs:
        candidate = shutil.which(binary, path=directory)
        if candidate and os.path.isabs(candidate) and outside_project(candidate):
            if label == "path":
                norm = os.path.normpath(directory)
                if norm == "/opt/homebrew/bin":
                    label = "homebrew"
                elif norm == "/usr/local/bin":
                    label = "usr-local"
                elif norm == os.path.normpath(str(home / ".local" / "bin")):
                    label = "local-bin"
            return candidate, exec_path, temp_root, label
    return "", "", temp_root, ""


def _resolve_client(binary: str) -> Tuple[str, str, str]:
    path, paths, temp_root, _ = _resolve_client_with_source(binary)
    return path, paths, temp_root


def _detect_desktop_apps(service: str) -> List[str]:
    names = _DESKTOP_APPS.get(service, ())
    if not names or os.name != "posix" or sys.platform != "darwin":
        return []
    roots = (Path("/Applications"), Path.home() / "Applications")
    found: List[str] = []
    for app_name in names:
        if any((root / app_name).is_dir() for root in roots):
            found.append(app_name)
    return found


def detect_installed_clients() -> Dict[str, Any]:
    """只读探测本机已安装的 CLI 与常见 macOS 桌面端，不联网、不启动客户端、不暴露绝对家目录路径。"""
    clients: Dict[str, Dict[str, Any]] = {}
    for service in ALL_TARGET_SERVICES:
        binary = _CLIENTS[service][0]
        try:
            path, _, _, source = _resolve_client_with_source(binary)
        except (OSError, RuntimeError):
            path, source = "", ""
        desktop_apps = _detect_desktop_apps(service)
        clients[service] = {
            "cli_installed": bool(path),
            "cli_command": binary,
            "cli_source": source if path else None,
            "desktop_apps": desktop_apps,
            "verifiable": bool(path),
        }
    return {"clients": clients}


def _stop(process: subprocess.Popen) -> None:
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except PermissionError:
            pass
    try:
        process.kill()
    except (ProcessLookupError, PermissionError):
        pass


def _apply_proxy_env(
    env: Dict[str, str],
    proxy: str,
    direct: bool,
    system_proxy: Optional[SystemProxyConfig],
) -> None:
    if direct:
        return
    if system_proxy is not None and system_proxy.has_fixed_proxy:
        http_val = system_proxy.http_proxy or system_proxy.socks_proxy
        https_val = system_proxy.https_proxy or system_proxy.socks_proxy or system_proxy.http_proxy
        all_val = system_proxy.socks_proxy or (http_val if http_val and http_val == https_val else "")
        if http_val:
            env["HTTP_PROXY"] = env["http_proxy"] = http_val
        if https_val:
            env["HTTPS_PROXY"] = env["https_proxy"] = https_val
        if all_val:
            env["ALL_PROXY"] = env["all_proxy"] = all_val
        merged_no_proxy = []
        seen = set()
        for key in ("NO_PROXY", "no_proxy"):
            for part in os.environ.get(key, "").split(","):
                cleaned = part.strip()
                if cleaned and cleaned.lower() not in seen:
                    seen.add(cleaned.lower())
                    merged_no_proxy.append(cleaned)
        for item in system_proxy_no_proxy_entries(system_proxy):
            if item.lower() not in seen:
                seen.add(item.lower())
                merged_no_proxy.append(item)
        if merged_no_proxy:
            env["NO_PROXY"] = env["no_proxy"] = ",".join(merged_no_proxy)
        return
    if proxy:
        for key in ("ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY"):
            env[key] = env[key.lower()] = proxy
        for key in ("NO_PROXY", "no_proxy"):
            if key in os.environ:
                env[key] = os.environ[key]


def _read_bounded_streams(
    proc: subprocess.Popen,
    timeout: float,
    limit: int,
    stderr_limit: int = _MAX_STDERR_BYTES,
) -> Tuple[str, bytes, bytes]:
    def valid_fd(stream: Any) -> Optional[int]:
        if os.name != "posix" or stream is None:
            return None
        try:
            raw_fd = stream.fileno()
            if isinstance(raw_fd, int) and raw_fd >= 0:
                return raw_fd
        except (AttributeError, OSError, ValueError):
            pass
        return None

    out_fd = valid_fd(proc.stdout)
    err_fd = valid_fd(proc.stderr)
    if out_fd is None:
        try:
            output, err_output = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _stop(proc)
            return "timeout", b"", b""
        out_bytes = b"" if output is None else output
        err_bytes = b"" if err_output is None else err_output[:stderr_limit]
        if len(out_bytes) > limit:
            return "overflow", b"", err_bytes
        return "ok", out_bytes, err_bytes

    deadline = time.monotonic() + timeout
    out_buf = bytearray()
    err_buf = bytearray()
    with selectors.DefaultSelector() as sel:
        sel.register(out_fd, selectors.EVENT_READ, data="stdout")
        if err_fd is not None and err_fd != out_fd:
            sel.register(err_fd, selectors.EVENT_READ, data="stderr")
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _stop(proc)
                return "timeout", b"", bytes(err_buf)
            events = sel.select(timeout=remaining)
            if not events:
                _stop(proc)
                return "timeout", b"", bytes(err_buf)
            for key, _ in events:
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                if key.data == "stdout":
                    if len(out_buf) + len(chunk) > limit:
                        _stop(proc)
                        return "overflow", b"", bytes(err_buf)
                    out_buf.extend(chunk)
                elif len(err_buf) < stderr_limit:
                    err_buf.extend(chunk[: stderr_limit - len(err_buf)])
    remaining = max(0.0, deadline - time.monotonic())
    try:
        proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        _stop(proc)
        return "timeout", b"", bytes(err_buf)
    return "ok", bytes(out_buf), bytes(err_buf)


def _run(
    name: str,
    proxy: str,
    direct: bool,
    system_proxy: Optional[SystemProxyConfig] = None,
) -> Tuple[str, Optional[str]]:
    binary, *args = _CLIENTS[name]
    # 不从项目目录或相对 PATH 选取同名程序。仅继承客户端执行和对应账号所需的环境。
    path, paths, temp_root = _resolve_client(binary)
    if not path:
        return "missing", None
    names = ("HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "SHELL", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
             "XDG_STATE_HOME", "XDG_CACHE_HOME", "SystemRoot", "APPDATA", "LOCALAPPDATA", "USERPROFILE")
    account = {"codex": ("CODEX_HOME", "OPENAI_API_KEY"), "claude": ("CLAUDE_CONFIG_DIR", "ANTHROPIC_API_KEY"),
               "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"), "antigravity": ()}
    env = {k: os.environ[k] for k in (*names, *account[name]) if k in os.environ}
    env["PATH"] = paths
    _apply_proxy_env(env, proxy, direct, system_proxy)
    expected = "IPPC-" + secrets.token_hex(6)
    prompt = "Do not use tools or access files. Reply with exactly this text and nothing else: " + expected
    with tempfile.TemporaryDirectory(prefix="ip-purity-check-", dir=temp_root) as empty:
        with subprocess.Popen([path, *args, prompt], cwd=empty, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=os.name == "posix") as proc:
            try:
                read_state, output, err_output = _read_bounded_streams(proc, _TIMEOUT, _MAX_OUTPUT_BYTES)
            except BaseException:
                _stop(proc)
                raise
            if read_state == "timeout":
                return "timeout", None
            if read_state == "overflow":
                return "unexpected", None
            if proc.returncode:
                return "failed", _classify_failure_reason(err_output)
            return ("verified" if _matches(name, output, expected) else "unexpected"), None


def verify_clients(
    names: Tuple[str, ...],
    proxy: str,
    direct: bool,
    system_proxy: Optional[SystemProxyConfig] = None,
) -> Dict[str, ClientCheck]:
    results = {}
    for name in names:
        start = time.monotonic()
        try:
            status, reason = _run(name, proxy, direct, system_proxy=system_proxy)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            status, reason = "unavailable", None
        results[name] = ClientCheck(status, int((time.monotonic() - start) * 1000), reason=reason)
    return results
