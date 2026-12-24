"""分级工具引擎：权限分级 + 硬护栏 + 审批队列 + 全量审计。

设计原则：安全不依赖模型自觉，所有约束在工具层强制执行。
- read：只读命令、系统快照、白名单路径读取，可自动执行
- write：写文件、重启白名单服务，默认需审批（allow_write=true 才自动放行）
- privileged：任意命令，默认永不自动执行，只能进入人工审批队列
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from llm import utc_now_iso

SHELL_META = re.compile(r"[;&|`$<>\n\r]")
READONLY_SUBCOMMANDS = {
    "systemctl": {"status", "show", "list-units", "list-services", "is-active", "is-enabled", "cat"},
}


class ToolBox:
    def __init__(self, config: dict[str, Any]):
        self.cfg = config
        self.sec = config["security"]
        self.agent = config["agent"]
        self.data_dir = Path(self.agent["data_dir"])
        for sub in ("workspace", "approvals", "reports"):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)
        self.audit_path = self.data_dir / "audit.jsonl"
        self.approvals_dir = self.data_dir / "approvals"
        self.workspace = self.data_dir / "workspace"
        self.env = {
            k: os.environ[k]
            for k in self.sec.get("env_allowlist", ["PATH", "LANG", "TZ", "HOME"])
            if k in os.environ
        }
        self.env.setdefault("HOME", str(self.data_dir))

    @property
    def specs(self) -> list[dict[str, Any]]:
        """OpenAI Function Calling 工具定义。"""
        return [
            {
                "type": "function",
                "function": {
                    "name": "get_system_snapshot",
                    "description": "采集当前服务器的结构化健康快照：CPU、内存、磁盘、负载、关键服务状态、最近错误日志。优先使用本工具，不要自己拼命令。",
                    "parameters": {"type": "object", "properties": {}, "required": []},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "run_readonly_command",
                    "description": "执行白名单内的只读运维命令（如 df、free、ps、ss、systemctl status、journalctl、tail 等）。禁止管道与重定向。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "command": {"type": "string", "description": "单条纯只读命令，不含管道、重定向或命令拼接"},
                            "reason": {"type": "string", "description": "执行原因"},
                        },
                        "required": ["command"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "read_file",
                    "description": "读取白名单目录下的文本文件，自动拒绝密钥、凭据、私钥等敏感路径。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "绝对路径"},
                            "max_lines": {"type": "integer", "description": "最多读取行数，默认 200"},
                        },
                        "required": ["path"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "list_directory",
                    "description": "列出白名单目录下的条目。",
                    "parameters": {
                        "type": "object",
                        "properties": {"path": {"type": "string", "description": "绝对路径"}},
                        "required": ["path"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "restart_service",
                    "description": "重启白名单内的 systemd 服务。属于写操作，未开启 allow_write 时进入人工审批。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "service": {"type": "string", "description": "服务名，不含参数"},
                            "reason": {"type": "string", "description": "重启原因"},
                        },
                        "required": ["service", "reason"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "write_file",
                    "description": "在工作区写入文本报告或脚本，仅限 writable_paths 目录。属于写操作。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "绝对路径，必须在 writable_paths 内"},
                            "content": {"type": "string", "description": "文件内容"},
                            "reason": {"type": "string", "description": "写入原因"},
                        },
                        "required": ["path", "content"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "run_privileged_command",
                    "description": "提交一条需要高权限或任意 shell 的命令供主人审批。模型不得要求绕过审批；调用后仅生成待审批单，不会立即执行。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "command": {"type": "string", "description": "完整命令"},
                            "reason": {"type": "string", "description": "为什么必须执行这条命令、影响范围与回滚方式"},
                        },
                        "required": ["command", "reason"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "finish",
                    "description": "任务完成，向主人输出简明结论与建议。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "summary": {"type": "string", "description": "结论摘要，含关键指标与已做动作"},
                        },
                        "required": ["summary"],
                    },
                },
            },
        ]

    def _audit(self, record: dict[str, Any]) -> None:
        record["ts"] = utc_now_iso()
        with self.audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _deny_hit(self, text: str, patterns: list[str]) -> str | None:
        for pat in patterns:
            try:
                if re.search(pat, text, re.IGNORECASE):
                    return pat
            except re.error:
                continue
        return None

    def _check_path(self, raw: str, bases: list[str]) -> tuple[Path | None, str | None]:
        try:
            path = Path(raw).expanduser().resolve(strict=False)
        except (OSError, ValueError):
            return None, "路径非法"
        deny = self._deny_hit(str(path), self.sec.get("deny_path_patterns", []))
        if deny:
            return None, f"命中敏感路径黑名单（{deny}）"
        if not any(str(path) == base or str(path).startswith(base.rstrip("/") + "/") for base in bases):
            return None, "路径不在允许目录内"
        return path, None

    def _run(
        self,
        command: str,
        use_shell: bool = False,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        started = time.monotonic()
        try:
            if use_shell:
                cmd: Any = command
            elif isinstance(command, (list, tuple)):
                cmd = [str(x) for x in command]
            else:
                cmd = shlex.split(str(command))
            proc = subprocess.run(
                cmd,
                shell=use_shell,
                capture_output=True,
                text=True,
                timeout=timeout or int(self.sec.get("command_timeout_sec", 30)),
                env=self.env,
                cwd=str(self.workspace),
                check=False,
            )
            out = (proc.stdout or "") + (("\n[stderr] " + proc.stderr) if proc.stderr else "")
            limit = int(self.sec.get("max_output_chars", 12000))
            return {
                "exit_code": proc.returncode,
                "output": out[:limit] + ("\n...[输出已截断]" if len(out) > limit else ""),
                "duration_ms": int((time.monotonic() - started) * 1000),
            }
        except subprocess.TimeoutExpired:
            return {"exit_code": 124, "output": "命令执行超时", "duration_ms": int((time.monotonic() - started) * 1000)}
        except (OSError, ValueError) as exc:
            return {"exit_code": 1, "output": f"执行失败: {exc}", "duration_ms": int((time.monotonic() - started) * 1000)}

    def _restart_cmd(self, service: str) -> list[str]:
        """非 root 服务账号依赖 install.sh 生成的白名单 sudoers，仅允许重启白名单服务。"""
        import shutil
        if hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo"):
            return ["sudo", "-n", "systemctl", "restart", service]
        return ["systemctl", "restart", service]

    def _queue_approval(self, tool: str, args: dict[str, Any], risk: str, reason: str) -> str:
        aid = uuid.uuid4().hex[:12]
        record = {
            "id": aid,
            "ts": utc_now_iso(),
            "tool": tool,
            "args": args,
            "risk": risk,
            "reason": reason,
            "status": "pending",
        }
        (self.approvals_dir / f"{aid}.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        self._audit({"tool": tool, "risk": risk, "args": args, "decision": "queued_for_approval", "approval_id": aid})
        return (
            f"[{risk}] 操作未执行，已生成审批单 {aid}。"
            f"请主人核对后运行 sysagent approve {aid} 放行，或 sysagent deny {aid} 拒绝。"
        )

    def call(self, name: str, args: dict[str, Any]) -> str:
        """模型发起的工具调用入口，返回给模型的文本结果。"""
        if name == "finish":
            summary = str(args.get("summary", ""))
            self._audit({"tool": "finish", "risk": "none", "decision": "done", "summary": summary[:300]})
            return summary

        if name == "get_system_snapshot":
            snap = self.system_snapshot()
            self._audit({"tool": name, "risk": "read", "decision": "allowed"})
            return json.dumps(snap, ensure_ascii=False, indent=2)

        if name == "run_readonly_command":
            return self._readonly_command(str(args.get("command", "")), str(args.get("reason", "")))

        if name == "read_file":
            return self._read_file(str(args.get("path", "")), int(args.get("max_lines", 200)))

        if name == "list_directory":
            return self._list_directory(str(args.get("path", "")))

        if name == "restart_service":
            svc = str(args.get("service", "")).strip()
            reason = str(args.get("reason", ""))
            if svc not in self.sec.get("service_restart_whitelist", []):
                self._audit({"tool": name, "risk": "write", "args": args, "decision": "denied", "why": "service_not_whitelisted"})
                return f"拒绝：服务 {svc} 不在重启白名单内。"
            if not self.sec.get("allow_write", False):
                return self._queue_approval(name, {"service": svc}, "write", reason)
            res = self._run(self._restart_cmd(svc))
            self._audit({"tool": name, "risk": "write", "args": args, "decision": "allowed", "exit_code": res["exit_code"]})
            return json.dumps(res, ensure_ascii=False)

        if name == "write_file":
            path, err = self._check_path(str(args.get("path", "")), self.sec.get("writable_paths", []))
            if err or path is None:
                self._audit({"tool": name, "risk": "write", "args": args, "decision": "denied", "why": err})
                return f"拒绝：{err}"
            if not self.sec.get("allow_write", False):
                return self._queue_approval(name, {"path": str(path), "content": str(args.get("content", ""))[:20000]}, "write", str(args.get("reason", "")))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(str(args.get("content", "")), encoding="utf-8")
            self._audit({"tool": name, "risk": "write", "args": {"path": str(path)}, "decision": "allowed"})
            return f"已写入 {path}"

        if name == "run_privileged_command":
            cmd = str(args.get("command", ""))
            reason = str(args.get("reason", ""))
            if self._deny_hit(cmd, self.sec.get("deny_command_patterns", [])):
                self._audit({"tool": name, "risk": "privileged", "args": args, "decision": "blocked_hard_deny"})
                return "拒绝：该命令命中毁灭性操作硬红线，无法进入审批流程。"
            if self.sec.get("allow_privileged", False):
                res = self._run(cmd, use_shell=True)
                self._audit({"tool": name, "risk": "privileged", "args": args, "decision": "auto_allowed", "exit_code": res["exit_code"]})
                return json.dumps(res, ensure_ascii=False)
            return self._queue_approval(name, {"command": cmd}, "privileged", reason)

        self._audit({"tool": name, "risk": "unknown", "decision": "denied", "why": "unknown_tool"})
        return f"拒绝：未知工具 {name}"

    def _readonly_command(self, command: str, reason: str) -> str:
        patterns = self.sec.get("deny_command_patterns", [])
        if self._deny_hit(command, patterns):
            self._audit({"tool": "run_readonly_command", "risk": "read", "args": {"command": command}, "decision": "blocked_hard_deny"})
            return "拒绝：命中命令黑名单。"
        if SHELL_META.search(command):
            self._audit({"tool": "run_readonly_command", "risk": "read", "args": {"command": command}, "decision": "denied", "why": "shell_metacharacters"})
            return "拒绝：只读命令不允许管道、重定向、命令拼接或变量展开。"
        try:
            argv = shlex.split(command)
        except ValueError as exc:
            return f"拒绝：命令解析失败 {exc}"
        if not argv:
            return "拒绝：空命令。"
        prog = os.path.basename(argv[0])
        allowed = self.sec.get("allowed_readonly_commands", [])
        if prog not in allowed:
            self._audit({"tool": "run_readonly_command", "risk": "read", "args": {"command": command}, "decision": "denied", "why": "command_not_whitelisted"})
            return f"拒绝：命令 {prog} 不在只读白名单内。"
        if prog in READONLY_SUBCOMMANDS:
            sub = next((a for a in argv[1:] if not a.startswith("-")), None)
            if sub and sub not in READONLY_SUBCOMMANDS[prog]:
                return f"拒绝：{prog} 只允许 {sorted(READONLY_SUBCOMMANDS[prog])} 子命令。"
        for token in argv[1:]:
            if token.startswith("/") or token.startswith("./") or token.startswith("../"):
                path, err = self._check_path(token, self.sec.get("readable_paths", []))
                if err:
                    return f"拒绝：{err}"
        res = self._run(argv)
        self._audit({"tool": "run_readonly_command", "risk": "read", "args": {"command": command, "reason": reason}, "decision": "allowed", "exit_code": res["exit_code"]})
        return json.dumps(res, ensure_ascii=False)

    def _read_file(self, raw_path: str, max_lines: int) -> str:
        path, err = self._check_path(raw_path, self.sec.get("readable_paths", []))
        if err or path is None:
            self._audit({"tool": "read_file", "risk": "read", "args": {"path": raw_path}, "decision": "denied", "why": err})
            return f"拒绝：{err}"
        if not path.is_file():
            return f"文件不存在：{path}"
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return f"读取失败：{exc}"
        limit = min(max(1, max_lines), 500)
        self._audit({"tool": "read_file", "risk": "read", "args": {"path": str(path)}, "decision": "allowed"})
        return "\n".join(lines[:limit]) + (f"\n...[仅显示前 {limit} 行，共 {len(lines)} 行]" if len(lines) > limit else "")

    def _list_directory(self, raw_path: str) -> str:
        path, err = self._check_path(raw_path, self.sec.get("readable_paths", []))
        if err or path is None:
            self._audit({"tool": "list_directory", "risk": "read", "args": {"path": raw_path}, "decision": "denied", "why": err})
            return f"拒绝：{err}"
        if not path.is_dir():
            return f"目录不存在：{path}"
        try:
            items = sorted(p.name for p in path.iterdir())
        except OSError as exc:
            return f"列目录失败：{exc}"
        self._audit({"tool": "list_directory", "risk": "read", "args": {"path": str(path)}, "decision": "allowed"})
        return "\n".join(items[:300])

    def system_snapshot(self) -> dict[str, Any]:
        snap: dict[str, Any] = {"ts": utc_now_iso()}
        try:
            snap["hostname"] = os.uname().nodename
            load = Path("/proc/loadavg").read_text(encoding="utf-8").split()
            snap["load_1m_5m_15m"] = [float(x) for x in load[:3]]
            snap["cpu_cores"] = os.cpu_count() or 1
            mem: dict[str, int] = {}
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                parts = line.split(":")
                if len(parts) == 2:
                    try:
                        mem[parts[0]] = int(parts[1].strip().split()[0])
                    except (ValueError, IndexError):
                        pass
            total = mem.get("MemTotal", 0)
            avail = mem.get("MemAvailable", mem.get("MemFree", 0))
            snap["mem_percent"] = round((total - avail) / total * 100, 1) if total else 0.0
            disks = []
            for path in ("/", "/var", "/home", "/boot"):
                st = os.statvfs(path)
                size = st.f_blocks * st.f_frsize
                free = st.f_bavail * st.f_frsize
                disks.append({
                    "mount": path,
                    "percent": round((size - free) / size * 100, 1) if size else 0.0,
                    "free_gb": round(free / 1024**3, 2),
                })
            snap["disks"] = disks
        except OSError as exc:
            snap["collect_error"] = str(exc)

        services = {}
        for svc in self.agent.get("critical_services", []):
            res = self._run(f"systemctl is-active {shlex.quote(svc)}", timeout=8)
            services[svc] = res["output"].strip()
        snap["critical_services"] = services
        err_res = self._run("journalctl -p err --since '15 minutes ago' -n 10 --no-pager -q", timeout=10)
        snap["recent_errors"] = err_res["output"][:3000] if err_res["exit_code"] == 0 else ""
        return snap

    def evaluate_heartbeat(self, snap: dict[str, Any]) -> list[str]:
        """规则引擎先判异常：一切正常则不调用 LLM，心跳零 Token 成本。"""
        th = self.agent.get("alert_thresholds", {})
        alerts: list[str] = []
        for disk in snap.get("disks", []):
            if disk["percent"] >= th.get("disk_percent", 85):
                alerts.append(f"磁盘 {disk['mount']} 使用率 {disk['percent']}%")
        if snap.get("mem_percent", 0) >= th.get("mem_percent", 90):
            alerts.append(f"内存使用率 {snap['mem_percent']}%")
        loads = snap.get("load_1m_5m_15m", [0, 0, 0])
        cores = snap.get("cpu_cores", 1)
        if loads and loads[0] >= cores * th.get("load_per_cpu", 2.0):
            alerts.append(f"1 分钟负载 {loads[0]} 超过 {cores} 核 × {th.get('load_per_cpu', 2.0)}")
        for svc, state in snap.get("critical_services", {}).items():
            if state != "active":
                alerts.append(f"关键服务 {svc} 状态异常：{state}")
        if snap.get("recent_errors", "").strip():
            alerts.append("系统日志近 15 分钟包含 error 级别记录")
        return alerts

    def approve(self, approval_id: str) -> str:
        path = self.approvals_dir / f"{approval_id}.json"
        if not path.is_file():
            return f"审批单不存在：{approval_id}"
        rec = json.loads(path.read_text(encoding="utf-8"))
        if rec["status"] != "pending":
            return f"审批单 {approval_id} 已处理（{rec['status']}）"
        ttl = int(self.sec.get("approval_ttl_hours", 24)) * 3600
        if time.time() - time.mktime(time.strptime(rec["ts"][:19], "%Y-%m-%dT%H:%M:%S")) > ttl:
            rec["status"] = "expired"
            path.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
            return f"审批单 {approval_id} 已过期"

        tool, args = rec["tool"], rec["args"]
        hard_deny = self._deny_hit(
            args.get("command", ""), self.sec.get("deny_command_patterns", [])
        )
        if hard_deny:
            rec["status"] = "blocked"
            path.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
            self._audit({"tool": "approve", "approval_id": approval_id, "decision": "blocked_hard_deny", "pattern": hard_deny})
            return f"拒绝执行：命中毁灭性操作硬红线（{hard_deny}）"

        if tool == "run_privileged_command":
            res = self._run(args["command"], use_shell=True, timeout=120)
        elif tool == "restart_service":
            if args.get("service") not in self.sec.get("service_restart_whitelist", []):
                res = {"exit_code": 1, "output": "服务不在白名单内"}
            else:
                res = self._run(self._restart_cmd(args["service"]))
        elif tool == "write_file":
            target = Path(args["path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(args["content"], encoding="utf-8")
            res = {"exit_code": 0, "output": f"已写入 {target}"}
        else:
            res = {"exit_code": 1, "output": f"不支持的审批工具 {tool}"}

        rec["status"] = "approved"
        rec["result"] = res
        path.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
        self._audit({"tool": "approve", "approval_id": approval_id, "decision": "approved", "exit_code": res["exit_code"]})
        return f"已执行审批单 {approval_id}：\n" + json.dumps(res, ensure_ascii=False)

    def deny(self, approval_id: str) -> str:
        path = self.approvals_dir / f"{approval_id}.json"
        if not path.is_file():
            return f"审批单不存在：{approval_id}"
        rec = json.loads(path.read_text(encoding="utf-8"))
        if rec["status"] != "pending":
            return f"审批单 {approval_id} 已处理（{rec['status']}）"
        rec["status"] = "denied"
        path.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
        self._audit({"tool": "deny", "approval_id": approval_id, "decision": "denied"})
        return f"已拒绝审批单 {approval_id}"
