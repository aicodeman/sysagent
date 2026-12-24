#!/usr/bin/env python3
"""sysagent 命令行入口：init / ask / heartbeat / daemon / approve / deny / pending / status / doctor"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import sys
import time
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from agent import SysAgent
from llm import BudgetExceeded, DailyBudget, LLMError, OpenAICompatClient
from tools import ToolBox

DEFAULT_CONFIG = BASE_DIR / "config.json"


def load_config(path: Path) -> dict:
    if not path.is_file():
        raise SystemExit(f"配置文件不存在：{path}\n请先运行：python3 cli.py init")
    return json.loads(path.read_text(encoding="utf-8"))


def build(config: dict, transport=None) -> tuple[SysAgent, ToolBox, DailyBudget, OpenAICompatClient]:
    toolbox = ToolBox(config)
    budget = DailyBudget(
        toolbox.data_dir,
        config["agent"].get("daily_budget_cny", 20.0),
        config["provider"].get("pricing_cny_per_million", {"input": 1.0, "output": 4.0}),
    )
    client = OpenAICompatClient(config, budget, transport=transport)
    return SysAgent(config, client, toolbox), toolbox, budget, client


def in_active_hours(window: str) -> bool:
    try:
        start_s, end_s = window.split("-")
        sh, sm = (int(x) for x in start_s.strip().split(":"))
        eh, em = (int(x) for x in end_s.strip().split(":"))
        now = datetime.now()
        cur = now.hour * 60 + now.minute
        start, end = sh * 60 + sm, eh * 60 + em
        return (start <= cur <= end) if start <= end else (cur >= start or cur <= end)
    except (ValueError, AttributeError):
        return True


def cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.output or DEFAULT_CONFIG)
    if target.exists() and not args.force:
        raise SystemExit(f"配置已存在：{target}（加 --force 覆盖）")
    template = BASE_DIR / (
        "config.deepseek.example.json" if args.profile == "deepseek" else "config.example.json"
    )
    shutil.copyfile(template, target)
    env_name = "SYSAGENT_API_KEY"
    print(f"已生成配置：{target}")
    print(f"请设置环境变量：export {env_name}='<你的 API Key>'")
    print("或直接在配置文件的 provider.api_key 中填写（注意不要提交到 Git）。")
    print("运行自检：python3 cli.py doctor")
    return 0


def cmd_ask(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    agent, _, _, _ = build(cfg)
    print(agent.run_task(args.prompt))
    return 0


def cmd_heartbeat(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    agent, _, _, _ = build(cfg)
    print(agent.heartbeat())
    return 0


def cmd_daemon(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    agent, _, _, _ = build(cfg)
    interval = int(args.interval or cfg["agent"].get("heartbeat_every_minutes", 60)) * 60
    window = cfg["agent"].get("active_hours", "00:00-23:59")
    enabled = cfg["agent"].get("heartbeat_enabled", True)
    stop = False

    def _stop(_signum, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    print(f"sysagent daemon 已启动，心跳间隔 {interval // 60} 分钟，活跃时段 {window}", flush=True)

    while not stop:
        if enabled and in_active_hours(window):
            try:
                result = agent.heartbeat()
                print(f"[{datetime.now():%F %T}] {result}", flush=True)
            except (BudgetExceeded, LLMError) as exc:
                print(f"[{datetime.now():%F %T}] 跳过本轮：{exc}", flush=True)
            except Exception as exc:  # 常驻进程不允许单次异常退出
                print(f"[{datetime.now():%F %T}] 巡检异常：{exc}", flush=True)
        else:
            print(f"[{datetime.now():%F %T}] 非活跃时段或心跳已关闭，跳过", flush=True)
        for _ in range(max(1, interval)):
            if stop:
                break
            time.sleep(1)
    print("sysagent daemon 已退出", flush=True)
    return 0


def cmd_pending(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    _, toolbox, _, _ = build(cfg)
    items = []
    for path in sorted(toolbox.approvals_dir.glob("*.json")):
        rec = json.loads(path.read_text(encoding="utf-8"))
        if rec.get("status") == "pending":
            items.append(rec)
    if not items:
        print("暂无待审批操作。")
    else:
        for rec in items:
            print(f"[{rec['id']}] {rec['risk']} | {rec['tool']} | {rec['ts']}")
            print(f"    原因：{rec.get('reason', '-')}")
            print(f"    参数：{json.dumps(rec['args'], ensure_ascii=False)[:400]}")
        print(f"\n放行：python3 cli.py approve <id>  拒绝：python3 cli.py deny <id>")
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    _, toolbox, _, _ = build(cfg)
    print(toolbox.approve(args.id))
    return 0


def cmd_deny(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    _, toolbox, _, _ = build(cfg)
    print(toolbox.deny(args.id))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    _, toolbox, budget, client = build(cfg)
    usage = budget.snapshot()
    pending = sum(
        1
        for p in toolbox.approvals_dir.glob("*.json")
        if json.loads(p.read_text(encoding="utf-8")).get("status") == "pending"
    )
    audit_lines = toolbox.audit_path.read_text(encoding="utf-8").splitlines() if toolbox.audit_path.exists() else []
    denied = sum(1 for line in audit_lines if '"decision": "denied' in line or '"blocked_hard_deny"' in line)
    print(json.dumps({
        "provider": cfg["provider"]["name"],
        "model": cfg["provider"]["model"],
        "api_key_configured": client.available(),
        "data_dir": str(toolbox.data_dir),
        "budget_limit_cny": budget.limit,
        "today_cost_cny": usage["cost_cny"],
        "today_calls": usage["calls"],
        "today_tokens": usage["prompt_tokens"] + usage["completion_tokens"],
        "pending_approvals": pending,
        "audit_events": len(audit_lines),
        "blocked_or_denied": denied,
        "allow_write": cfg["security"].get("allow_write", False),
        "allow_privileged": cfg["security"].get("allow_privileged", False),
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    _, toolbox, budget, client = build(cfg)
    problems = []
    if not client.available():
        problems.append(f"未配置 API Key（环境变量 {cfg['provider'].get('api_key_env')}）")
    if budget.limit > 0 and budget.snapshot()["cost_cny"] >= budget.limit:
        problems.append("当日预算已熔断")
    if cfg["security"].get("allow_privileged", False):
        problems.append("安全警告：allow_privileged=true，高权限命令将自动执行")
    if not toolbox.workspace.is_dir():
        problems.append("工作区目录不可写")

    print(f"配置文件：{args.config}")
    print(f"模型：{cfg['provider']['model']} @ {cfg['provider']['base_url']}")
    print(f"数据目录：{toolbox.data_dir}")
    print(f"今日已用：{budget.snapshot()['cost_cny']:.4f} / {budget.limit:.2f} 元")
    print(f"权限：allow_write={cfg['security'].get('allow_write', False)}, allow_privileged={cfg['security'].get('allow_privileged', False)}")
    if problems:
        print("\n待处理：")
        for p in problems:
            print(f"  - {p}")
    else:
        print("\n基础检查通过。")

    if args.live:
        try:
            msg = client.chat([{"role": "user", "content": "只回复两个字：正常"}], model=cfg["provider"].get("heartbeat_model"))
            print("模型连通性：正常 ->", str(msg.get("content", ""))[:100])
        except (BudgetExceeded, LLMError) as exc:
            print("模型连通性：失败 ->", exc)
            problems.append("模型连通性失败")
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="sysagent", description="自研 7x24 Linux 运维 Agent")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG), help="配置文件路径")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="生成配置文件")
    p_init.add_argument("--profile", choices=["hy4", "deepseek"], default="hy4")
    p_init.add_argument("--output", default=None)
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_ask = sub.add_parser("ask", help="执行单次运维任务")
    p_ask.add_argument("prompt")
    p_ask.set_defaults(func=cmd_ask)

    sub.add_parser("heartbeat", help="执行一次规则巡检（无异常不调用模型）").set_defaults(func=cmd_heartbeat)
    sub.add_parser("pending", help="列出待审批操作").set_defaults(func=cmd_pending)

    p_ap = sub.add_parser("approve", help="放行审批单")
    p_ap.add_argument("id")
    p_ap.set_defaults(func=cmd_approve)

    p_dn = sub.add_parser("deny", help="拒绝审批单")
    p_dn.add_argument("id")
    p_dn.set_defaults(func=cmd_deny)

    sub.add_parser("status", help="查看预算与审计概况").set_defaults(func=cmd_status)

    p_doc = sub.add_parser("doctor", help="环境与连通性自检")
    p_doc.add_argument("--live", action="store_true", help="实际调用一次模型验证 Key 与网络")
    p_doc.set_defaults(func=cmd_doctor)

    p_dae = sub.add_parser("daemon", help="7x24 常驻巡检")
    p_dae.add_argument("--interval", type=int, default=None, help="覆盖心跳间隔（分钟）")
    p_dae.set_defaults(func=cmd_daemon)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
