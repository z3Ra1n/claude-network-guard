#!/bin/bash
# 做成可以直接下载的安装包：App、「应用程序」快捷方式和安装说明。没有苹果公证，第一次打开要在系统设置里放行。
set -euo pipefail
cd "$(dirname "$0")/.."
./build-app.sh
out="build/Claude-Network-Guard.dmg"
folder="$(mktemp -d)"
trap 'rm -rf "$folder"' EXIT
ditto "build/Claude Network Guard.app" "$folder/Claude Network Guard.app"
ln -s /Applications "$folder/应用程序"
# 开头三个字节让「文本编辑」认出是 UTF-8，中文不会变成乱码。
{ printf '\xef\xbb\xbf'; cat assets/dmg-readme.txt; } > "$folder/先看这里.txt"
for try in 1 2 3; do
  # 系统偶尔说“资源忙”，稍等再试。
  if hdiutil create -quiet -volname "Claude Network Guard" -srcfolder "$folder" -format UDZO -ov "$out"; then break; fi
  [ "$try" -lt 3 ] || { echo "安装包没做成"; exit 1; }
  sleep 5
done
echo "已生成 ${out}（$(du -h "$out" | awk '{print $1}')）"
shasum -a 256 "$out"
