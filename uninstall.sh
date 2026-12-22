#!/bin/bash
# 完整卸载，恢复系统原状。
set -euo pipefail
cd "$(dirname "$0")"
if pgrep -f "Network Guard.app/Contents/MacOS/(App|Claude)NetworkGuard" >/dev/null; then echo "请先退出 Guard（菜单栏的盾牌 → 退出）"; exit 1; fi
sudo bash scripts/uninstall-component.sh
rm -rf "/Applications/Claude Network Guard.app" "/Applications/App Network Guard.app"
echo "已卸载。设置、记录和认可过的 IP 还留着，不需要的话运行下面两行删除："
echo "  defaults delete local.appnetworkguard.main"
echo "  rm -rf ~/Library/Application\ Support/Claude\ Network\ Guard"
