#!/usr/bin/env bash
# sysagent 一键安装为 systemd 常驻服务（需 root 或 sudo）
set -euo pipefail
export HOME="${HOME:-/home/user}"

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROFILE="${1:-hy4}"
INSTALL_DIR="/opt/sysagent"
DATA_DIR="/var/lib/sysagent"
CONF_DIR="/etc/sysagent"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "请以 root 或 sudo 运行：sudo bash install.sh [hy4|deepseek]" >&2
  exit 1
fi

PY="/usr/bin/python3"
if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
  PY="$(command -v python3 || true)"
fi
if [[ -z "$PY" ]] || ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
  echo "需要 Python 3.8 及以上版本" >&2
  exit 1
fi
echo "使用 Python: $PY ($("$PY" -V 2>&1))"

id -u sysagent >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin sysagent
mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$DATA_DIR/workspace" "$DATA_DIR/approvals" "$DATA_DIR/reports" "$DATA_DIR/sessions" "$DATA_DIR/usage" /tmp/sysagent "$CONF_DIR"

install -m 644 "$SRC_DIR"/*.py "$INSTALL_DIR/"
install -m 755 "$SRC_DIR/cli.py" "$INSTALL_DIR/cli.py"

if [[ "$PROFILE" == "deepseek" ]]; then
  TEMPLATE="$SRC_DIR/config.deepseek.example.json"
else
  TEMPLATE="$SRC_DIR/config.example.json"
fi

if [[ ! -f "$CONF_DIR/config.json" ]]; then
  "$PY" - "$TEMPLATE" "$CONF_DIR/config.json" "$DATA_DIR" <<'PYEOF'
import json, sys
src, dst, data_dir = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = json.load(open(src, encoding="utf-8"))
cfg["agent"]["data_dir"] = data_dir
with open(dst, "w", encoding="utf-8") as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)
PYEOF
  echo "已生成配置：$CONF_DIR/config.json"
else
  echo "保留现有配置：$CONF_DIR/config.json"
fi

if [[ ! -f "$CONF_DIR/env" ]]; then
  printf 'SYSAGENT_API_KEY=\n' > "$CONF_DIR/env"
  echo "已生成密钥文件：$CONF_DIR/env"
fi

chown -R sysagent:sysagent "$DATA_DIR" /tmp/sysagent
chown root:sysagent "$CONF_DIR"
chmod 750 "$CONF_DIR"
chown root:sysagent "$CONF_DIR/config.json" "$CONF_DIR/env"
chmod 640 "$CONF_DIR/config.json"
chmod 600 "$CONF_DIR/env"

if command -v visudo >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
  SUDOERS="/etc/sudoers.d/sysagent"
  SUDO_BIN="$(command -v systemctl)"
  {
    echo "# sysagent: 仅允许重启白名单服务（需先经过审批单）"
    for svc in $("$PY" -c "import json;print(' '.join(json.load(open('$CONF_DIR/config.json'))['security'].get('service_restart_whitelist',[])))"); do
      echo "sysagent ALL=(root) NOPASSWD: $SUDO_BIN restart $svc"
    done
  } > "${SUDOERS}.tmp"
  chmod 440 "${SUDOERS}.tmp"
  if visudo -cf "${SUDOERS}.tmp" >/dev/null 2>&1; then
    mv "${SUDOERS}.tmp" "$SUDOERS"
    echo "已生成最小 sudo 授权：$SUDOERS"
  else
    echo "警告：sudoers 校验失败，已跳过；服务重启审批可能受限" >&2
    mv "${SUDOERS}.tmp" "${SUDOERS}.invalid"
  fi
fi

sed "s|__PYTHON__|$PY|g" "$SRC_DIR/sysagent.service" > /etc/systemd/system/sysagent.service
chmod 644 /etc/systemd/system/sysagent.service
systemctl daemon-reload
systemctl enable sysagent.service >/dev/null 2>&1 || true

echo ""
echo "=== 安装完成（尚未启动）==="
echo "1) 填写 API Key：  sudo nano $CONF_DIR/env"
echo "2) 启动服务：      sudo systemctl start sysagent && sudo systemctl status sysagent"
echo "3) 查看日志：      sudo journalctl -u sysagent -f"
echo "4) 手动巡检：      sudo -u sysagent $PY $INSTALL_DIR/cli.py --config $CONF_DIR/config.json heartbeat"
echo "5) 查看待审批：    sudo -u sysagent $PY $INSTALL_DIR/cli.py --config $CONF_DIR/config.json pending"
echo ""
echo "安全提醒：确认 UFW 仅开放 SSH（sudo ufw status），不要把 18789 类端口暴露公网；"
echo "          本服务默认不允许写操作与高权限命令自动执行，需人工 approve 放行。"
