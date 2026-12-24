#!/bin/bash
# 在 GitHub 的临时 Mac 上，按陌生人下载的样子从头走一遍：没有 Xcode，装安装包，真的断网、拦截，再卸干净。
set -uo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo "只能在 GitHub 的临时机器上运行：它会挪走 Xcode、改系统设置"; exit 1; }
dmg="${1:?缺少安装包}"
app="/Applications/Claude Network Guard.app"
tools=/Library/PrivilegedHelperTools/AppNetworkGuard
bundle="$(plutil -extract CFBundleIdentifier raw Info.plist)"
shots="$PWD/shots"; mkdir -p "$shots"
failed=0
say() { echo "$1"; echo "$1  " >> "$GITHUB_STEP_SUMMARY"; }
# 说明里要是有 $(…)，它会盖掉 $?，结果要先存下来再传。
check() { if [ "$2" = 0 ]; then say "✅ $1"; else say "❌ $1"; failed=1; fi; }
not() { if "$@"; then return 1; else return 0; fi; }
# 没人在旁边点弹窗，会等授权的命令都限时，到点就算失败。
limit() { perl -e 'alarm shift; exec @ARGV' "$@"; }
shot() { limit 15 screencapture -x -t jpg "$shots/$1.jpg" 2>/dev/null && sips -Z 1600 "$shots/$1.jpg" > /dev/null 2>&1; }
launch() { limit 20 open "$1"; }
running() { pgrep -x ClaudeNetworkGuard > /dev/null; }
# 被系统拦住时，进程已经建好但停着不动，所以看有没有窗口。
windows() { limit 15 osascript -l JavaScript -e 'ObjC.import("AppKit"); ObjC.import("CoreGraphics"); const ids = ObjC.unwrap($.NSRunningApplication.runningApplicationsWithBundleIdentifier("'"$bundle"'")).map(a => a.processIdentifier); ObjC.deepUnwrap(ObjC.castRefToObject($.CGWindowListCopyWindowInfo(0, 0))).filter(w => ids.includes(w.kCGWindowOwnerPID)).length'; }
# 列出某个程序窗口里看得到的字；再给一个名字，就点那个按钮。
ui() { limit 45 osascript - "$@" 2>&1 <<'AS'
on run argv
  set found to ""
  tell application "System Events"
    tell process (item 1 of argv)
      set everything to entire contents of window 1
      repeat with e in everything
        try
          set t to name of e
          if t is not missing value and t is not "" then
            if (count of argv) > 1 and t is (item 2 of argv) then
              click e
              return "点了 " & t
            end if
            set found to found & t & " | "
          end if
        end try
      end repeat
    end tell
  end tell
  if (count of argv) > 1 then error "没找到 " & (item 2 of argv) & "：" & found
  return found
end run
AS
}
quit() { limit 15 osascript -l JavaScript -e 'ObjC.import("AppKit"); ObjC.unwrap($.NSRunningApplication.runningApplicationsWithBundleIdentifier("'"$bundle"'")).forEach(a => a.terminate)' > /dev/null 2>&1; sleep 3; }
ask() { printf '%s\n' "$1" | nc -U -w "${2:-5}" /var/run/appnetworkguard/control.sock; }
reach() { nc -z -G 5 -w 5 "$1" 443 > /dev/null 2>&1; }
say "### macOS $(sw_vers -productVersion)（$(uname -m)）"

echo "== 1. 变成一台没有开发工具的 Mac"
sudo mkdir -p /var/hidden
sudo mv /Applications/Xcode*.app /Library/Developer/CommandLineTools /var/hidden/ 2>/dev/null
sudo xcode-select --reset 2>/dev/null
not xcode-select -p > /dev/null 2>&1; check "这台 Mac 上没有 Xcode，也没有命令行工具" $?
spctl --status | grep -q enabled || sudo spctl --global-enable
echo "   系统的下载检查：$(spctl --status 2>&1)"

echo "== 2. 像浏览器那样下载，拖进「应用程序」"
mark="0083;$(printf '%x' "$(date +%s)");Safari;$(uuidgen)"
xattr -w com.apple.quarantine "$mark" "$dmg"
volume="$(mktemp -d)"
hdiutil attach -quiet -nobrowse -mountpoint "$volume" "$dmg"; ok=$?; check "安装包能打开：$(ls "$volume" | tr '\n' ' ')" $ok
launch "$volume"; sleep 3; shot 0-installer; limit 10 osascript -e 'tell application "Finder" to close every window' 2>/dev/null
ditto "$volume/Claude Network Guard.app" "$app"
xattr -r -w com.apple.quarantine "$mark" "$app"
codesign --verify --strict --deep "$app"; check "App 的签名完整" $?
spctl --assess --type execute -vv "$app" 2>&1 | sed 's/^/   系统判断：/'
# 系统弹窗等人点的时候 open 不会返回，到点放弃。
launch "$app"; shot 1-blocked
[ "$(windows)" = 0 ]; check "用户放行之前，系统不让它运行" $?
echo "   $(ui CoreServicesUIAgent Done)"
launch "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Security"; sleep 5; shot 2-open-anyway
settings="$(ui "System Settings")"; grep -q "was blocked to protect" <<< "$settings"; check "系统设置里出现「仍要打开」那一栏" $?
killall "System Settings" CoreServicesUIAgent 2>/dev/null; killall -9 ClaudeNetworkGuard 2>/dev/null; sleep 2

echo "== 3. 用户点了「仍要打开」之后（这里直接去掉 App 本身的下载标记，自带的小工具还留着）"
xattr -d com.apple.quarantine "$app"; xattr -d com.apple.quarantine "$app/Contents/MacOS/ClaudeNetworkGuard"
launch "$app"; sleep 6; shot 3-first-run
[ "$(windows)" -gt 0 ] && running; check "App 能打开，没有闪退" $?
# 「我知道了」是默认按钮，按回车等于点它。
limit 15 osascript -e 'tell application "System Events" to tell process "ClaudeNetworkGuard"' -e 'set frontmost to true' -e 'delay 1' -e 'key code 36' -e 'end tell' > /dev/null; sleep 3; shot 3-home
home="$(ui ClaudeNetworkGuard)"; grep -q "隔离组件 | 没有安装" <<< "$home"; ok=$?; check "首页提示组件没有安装" $ok; [ "$ok" = 0 ] || echo "   首页的字：$home"
not xattr -p com.apple.quarantine "$app/Contents/MacOS/guardwatch" > /dev/null 2>&1; check "App 去掉了自带小工具上的下载标记" $?
[ "$("$app/Contents/Resources/guard-shell.sh" 2>&1)" = "还没安装隔离组件" ]; check "自带的终端脚本能运行" $?

echo "== 4. 装后台组件（和 App 里点「安装组件」执行的是同一句，这里用 sudo 代替输密码）"
build="$(sed -nE 's/.*static let build = "([^"]+)".*/\1/p' Sources/GuardCore/Contract.swift)"
admin() { sudo perl -e 'alarm shift; exec @ARGV' 90 osascript -e "do shell script \"/bin/bash '$app/Contents/Resources/$1' '$app/Contents/MacOS' '$(id -u)' '$build'\" with administrator privileges"; }
admin install-component.sh; check "后台组件装好了" $?
[ "$(ask '{"command":"status"}' | jq -r .build)" = "$build" ]; check "后台组件在运行，版本是 $build" $?
sleep 4; shot 4-component-ready

echo "== 5. 真的启动保护、断网、拦截"
reach claude.ai; check "对照：保护前，普通程序能连上 claude.ai" $?
line="$(route -n get default | awk '/interface:/{print $2}')"
reply="$(ask "{\"command\":\"arm\",\"mode\":\"pin\",\"interface\":\"$line\",\"confined\":true,\"domains\":[\"anthropic.com\",\"claude.ai\",\"claude.com\",\"claudeusercontent.com\"]}" 30)"
[ "$(jq -r .state <<< "$reply")" = armed ]; check "启动保护（锁定 ${line}）" $? 
[ "$(jq -r .state <<< "$reply")" = armed ] || jq -c '{state,error,reason}' <<< "$reply"
for _ in $(seq 1 15); do
  status="$(ask '{"command":"status"}')"
  [ "$(jq -r '.shield.verified and .shield.traced' <<< "$status")" = true ] && break
  sleep 1
done
[ "$(jq -r .shield.verified <<< "$status")" = true ]; check "拦截规则已验证生效" $?
[ "$(jq -r .shield.traced <<< "$status")" = true ]; check "认软件的功能已验证可用" $?
log="$(mktemp)"
GUARD_CONFINE='' "$tools/guardrun" /bin/sh -c 'while :; do /usr/bin/curl -q -sS -o /dev/null -m 4 -w "%{http_code}\n" https://www.apple.com/ 2>/dev/null; sleep 1; done' >> "$log" &
sleep 8; grep -qE '^(2|3)' "$log"; check "保护里的程序能上网" $?
ask '{"command":"block"}' 20 | jq -r '"   断网后的状态：\(.state)"'
sleep 5; : > "$log"; sleep 12
tries="$(grep -c . "$log")"; [ "$tries" -gt 0 ] && not grep -qE '^(2|3)' "$log"; check "断网后，保护里的程序一次也连不出去（试了 ${tries} 次）" $?
reach www.apple.com; check "断网后，别的软件照常上网" $?
not reach claude.ai; check "断网后，别的软件也连不上 claude.ai" $?
for _ in $(seq 1 12); do
  caught="$(ask '{"command":"status"}' | jq -c '[.shield.caught[]? | {source,app,tool,path,interface,sites}]')"
  jq -e 'any(.[]; .source == "program" and ((.path // "") | endswith("/nc")))' <<< "$caught" > /dev/null && break
  sleep 1
done
jq -e 'any(.[]; .source == "program" and ((.path // "") | endswith("/nc")))' <<< "$caught" > /dev/null; check "认出了被拦的是 nc" $?
echo "   认出：$caught"
ask '{"command":"status"}' | jq -r '.events[-4:][] | "   记录：\(.kind) \(.detail)"'
sleep 2; shot 5-blocked-program
[ "$(ask '{"command":"terminate"}' 20 | jq -r .state)" = idle ]; check "停止保护" $?
reach claude.ai; check "停止后，网络恢复原样" $?

echo "== 6. 卸载"
quit; not running; check "App 能正常退出" $?; killall ClaudeNetworkGuard 2>/dev/null
admin uninstall-component.sh; check "移除组件" $?
[ ! -e "$tools" ] && [ ! -e /Library/LaunchDaemons/local.appnetworkguard.netd.plist ] && not dscl . -read /Groups/appnetguard > /dev/null 2>&1; check "没有留下后台文件、服务和用户组" $?

echo "== 7. 不拖出来，直接在安装包里打开"
hdiutil detach -quiet -force "$volume"; xattr -d com.apple.quarantine "$dmg"; hdiutil attach -quiet -nobrowse -mountpoint "$volume" "$dmg"
launch "$volume/Claude Network Guard.app"; shot 6-opened-in-dmg
limit 15 osascript -e 'tell application "System Events" to tell process "ClaudeNetworkGuard" to get value of static texts of window 1' 2>/dev/null | sed 's/^/   弹窗：/'
killall ClaudeNetworkGuard 2>/dev/null
exit "$failed"
