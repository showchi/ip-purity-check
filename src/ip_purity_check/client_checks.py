"""用户按名称选择的单次本机客户端验证。默认检测、定时刷新和重算均不启动客户端。"""

from __future__ import annotations

import json
import os
import secrets
import selectors
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .models import ALL_TARGET_SERVICES, ClientCheck
from .system_proxy import SystemProxyConfig, system_proxy_no_proxy_entries

_TIMEOUT = 45
_MAX_OUTPUT_BYTES = 1024 * 1024
_CLIENTS = {
    "codex": ("codex", "exec", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only",
              "--ignore-user-config", "--json"),
    "claude": ("claude", "--no-session-persistence", "--tools", "", "--strict-mcp-config",
               "--max-turns", "1", "--output-format", "json", "-p"),
    "gemini": ("gemini", "--output-format", "json", "-p"),
    "antigravity": ("agy", "--sandbox", "--mode", "default", "--print-timeout", "40s",
                    "--output-format", "json", "-p"),
}
_STATUSES = ("verified", "missing", "timeout", "failed", "unexpected", "unavailable")


def parse_client_checks(raw: Any) -> Dict[str, ClientCheck]:
    """只保留结构化结果。JSON 输入不能提供命令、提示词、参数或执行授权。"""
    if not isinstance(raw, dict):
        raise ValueError("client_checks 必须为对象")
    result = {}
    for name, row in raw.items():
        if name not in ALL_TARGET_SERVICES or not isinstance(row, dict) or set(row) != {"status", "elapsed_ms"}:
            raise ValueError("client_checks 服务或字段不合法")
        ms = row["elapsed_ms"]
        if row["status"] not in _STATUSES or type(ms) is not int or not 0 <= ms <= 2**31 - 1:
            raise ValueError("客户端验证结果不合法")
        result[name] = ClientCheck(row["status"], ms)
    return result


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


def _resolve_client(binary: str) -> Tuple[str, str, str]:
    cwd = Path.cwd().resolve()
    home = Path.home().resolve()
    root = next((directory for directory in (cwd, *cwd.parents) if (directory / ".git").exists()), cwd)

    def outside_project(candidate: str, *, is_dir: bool = False) -> bool:
        resolved = Path(candidate).resolve()
        if root == home or root.parent == root:
            if cwd != root:
                return resolved != root and resolved != cwd and cwd not in resolved.parents
            if is_dir:
                return resolved not in (root, cwd)
            return resolved not in (root, cwd) and resolved.parent != cwd
        return resolved != root and root not in resolved.parents

    paths = [p for p in os.get_exec_path() if os.path.isabs(p) and outside_project(p, is_dir=True)]
    temp_root = next((p for p in (tempfile.gettempdir(), "/private/tmp", "/tmp")
                      if os.path.isabs(p) and os.path.isdir(p) and outside_project(p, is_dir=True)), "")
    if not temp_root:
        raise OSError("没有可用的工作区外临时目录")
    for directory in paths:
        candidate = shutil.which(binary, path=directory)
        if candidate and os.path.isabs(candidate) and outside_project(candidate):
            return candidate, os.pathsep.join(paths), temp_root
    return "", "", temp_root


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


def _read_bounded_stdout(proc: subprocess.Popen, timeout: float, limit: int) -> Tuple[str, bytes]:
    fd: Optional[int] = None
    if os.name == "posix" and proc.stdout is not None:
        try:
            raw_fd = proc.stdout.fileno()
            if isinstance(raw_fd, int) and raw_fd >= 0:
                fd = raw_fd
        except (AttributeError, OSError, ValueError):
            fd = None
    if fd is None:
        try:
            output, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _stop(proc)
            return "timeout", b""
        if len(output) > limit:
            return "overflow", b""
        return "ok", output

    deadline = time.monotonic() + timeout
    buf = bytearray()
    with selectors.DefaultSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _stop(proc)
                return "timeout", b""
            events = sel.select(timeout=remaining)
            if not events:
                _stop(proc)
                return "timeout", b""
            chunk = os.read(fd, min(65536, limit + 1 - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > limit:
                _stop(proc)
                return "overflow", b""
    remaining = max(0.0, deadline - time.monotonic())
    try:
        proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        _stop(proc)
        return "timeout", b""
    return "ok", bytes(buf)


def _run(
    name: str,
    proxy: str,
    direct: bool,
    system_proxy: Optional[SystemProxyConfig] = None,
) -> str:
    binary, *args = _CLIENTS[name]
    # 不从项目目录或相对 PATH 选取同名程序。仅继承客户端执行和对应账号所需的环境。
    path, paths, temp_root = _resolve_client(binary)
    if not path:
        return "missing"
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
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              start_new_session=os.name == "posix") as proc:
            try:
                read_state, output = _read_bounded_stdout(proc, _TIMEOUT, _MAX_OUTPUT_BYTES)
            except BaseException:
                _stop(proc)
                raise
            if read_state == "timeout":
                return "timeout"
            if read_state == "overflow":
                return "unexpected"
            if proc.returncode:
                return "failed"
            return "verified" if _matches(name, output, expected) else "unexpected"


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
            status = _run(name, proxy, direct, system_proxy=system_proxy)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            status = "unavailable"
        results[name] = ClientCheck(status, int((time.monotonic() - start) * 1000))
    return results
