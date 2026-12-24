# sysagent

自研的 7×24 Linux 服务器运维 Agent。纯 Python 标准库实现，零第三方依赖，兼容 Python 3.8+（含银河麒麟 V10 自带版本）。默认接入腾讯混元 **Hy4** 或 **DeepSeek V4.1 Flash**，国内直连，无需出境代理。

与通用 Agent 框架不同，`sysagent` 把安全边界做在**代码层**而不是依赖模型自觉：权限分级、命令与路径硬护栏、人工审批队列、全量审计日志、按日预算熔断，以及「规则引擎先判异常、一切正常不调用模型」的零 Token 心跳。

## 特性

- **双模型开箱即用**：`hy4` / `hy4-flash`（腾讯云 TokenHub）与 `deepseek-flash`（DeepSeek V4.1-Flash-1214），均走 OpenAI Chat Completions + Function Calling；切换模型只改配置。
- **零 Token 心跳**：本地规则引擎采集 CPU、内存、磁盘、负载、关键服务与近期错误日志；无异常直接结束、不调用大模型，只有异常才唤醒 LLM 分析。
- **三级权限模型**：
  - `read`：只读白名单命令、系统快照、白名单路径读取，自动执行；
  - `write`：重启白名单服务、写工作区文件，默认转人工审批；
  - `privileged`：任意命令，默认永不自动执行，只能进入审批队列。
- **硬护栏**：禁止 shell 元字符拼接与管道、敏感路径（`/etc/shadow`、SSH 私钥、`.env` 等）拒绝、毁灭性命令（`rm -rf /`、`curl|sh` 等）不可进入审批；API Key 不进入子进程环境；日志与文件内容一律按不可信数据处理，防提示注入。
- **预算熔断**：按模型单价估算每日 Token 费用，达到上限立即停止调用 API。
- **全量审计**：所有工具调用写入 `audit.jsonl`，审批单独立落盘，会话与巡检报告可追溯。
- **systemd 常驻**：专用非 root 用户、`ProtectSystem=strict`、最小白名单 sudoers（仅允许重启白名单服务）。

## 快速开始

```bash
git clone https://github.com/aicodeman/sysagent.git
cd sysagent

# 1) 生成配置（hy4 或 deepseek）
sudo bash install.sh hy4

# 2) 填写 API Key
sudo nano /etc/sysagent/env

# 3) 启动常驻服务
sudo systemctl start sysagent
sudo journalctl -u sysagent -f
```

不装为服务的本地试用：

```bash
python3 cli.py init --profile hy4
export SYSAGENT_API_KEY='<你的 API Key>'
python3 cli.py doctor --live
python3 cli.py heartbeat
python3 cli.py ask "检查磁盘使用率和系统负载"
```

## 模型接入说明

| 模型 | Base URL | model 参数 | 备注 |
|---|---|---|---|
| 腾讯混元 Hy4 | `https://tokenhub.tencentmaas.com/v1` | `hy4`（轻量档 `hy4-flash`） | 需开通 TokenHub 按量计费；**Token Plan 套餐禁止用于自动化脚本或后端非交互式调用** |
| DeepSeek V4.1 Flash | `https://api.deepseek.com` | `deepseek-flash` | 高峰时段 9:00–12:00、14:00–18:00 价格为闲时两倍 |

价格与模型名可能变化，以服务商官方文档为准；`daily_budget_cny` 与 `pricing_cny_per_million` 可按实际账单调整。

## 命令一览

| 命令 | 说明 |
|---|---|
| `init [--profile hy4\|deepseek]` | 生成配置文件 |
| `doctor [--live]` | 环境与连通性自检（`--live` 实际调用一次模型） |
| `heartbeat` | 执行一次规则巡检，无异常不调用模型 |
| `daemon [--interval N]` | 7×24 常驻巡检，按 `active_hours` 与心跳间隔调度 |
| `ask "<问题>"` | 执行单次运维任务 |
| `pending` | 列出待审批操作 |
| `approve <id>` / `deny <id>` | 放行或拒绝审批单 |
| `status` | 查看当日预算、Token 用量与审计概况 |

## 安全边界

默认 `allow_write=false`、`allow_privileged=false`，即「全自动只读巡检 + 人工把关变更」。任何写操作都会生成审批单，由主人核对 `pending` 后手动放行。不要把个人主账号、密码管理器或钱包私钥放在 agent 所在主机；建议部署在独立 VPS 上，仅开放 SSH。

## 自测

无需 API Key 即可运行 21 项安全与功能自测：

```bash
python3 selftest.py
```

覆盖只读放行、管道与命令拼接拦截、敏感路径拒绝、API Key 不泄露、审批与拒绝流、硬红线、提示注入拦截、预算熔断、心跳零 Token 与审计落盘。

## 文件结构

```
cli.py                        # 命令行入口
agent.py                      # 多轮 Function Calling 主循环与心跳
llm.py                        # OpenAI 兼容客户端与按日预算熔断
tools.py                      # 分级工具引擎、硬护栏、审批队列、审计
config.example.json           # 腾讯混元 Hy4 配置模板
config.deepseek.example.json  # DeepSeek V4.1 Flash 配置模板
sysagent.service              # systemd unit 模板
install.sh                    # 一键安装为常驻服务
selftest.py                   # 无需 API Key 的自测
```

## 许可证

MIT License，详见 [LICENSE](LICENSE)。
