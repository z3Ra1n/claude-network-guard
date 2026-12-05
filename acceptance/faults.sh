#!/bin/bash
# 故障验收（root）：faults.sh <用户名> <输出文件> [quick]。覆盖守护进程/转发器崩溃、防火墙被关、USB 掉线，并抓包。
# 仅供维护者在专用的隔离测试 Mac 上运行：它会整体停用防火墙（影响这台 Mac 上所有软件的 PF 规则）、强杀组件、停用网卡。
# 不要在日常使用的 Mac 上运行，也不要用真实账号。全部通过时退出码为 0，否则为 1。
set -u
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ "$(id -u)" = 0 ] || { echo "需要 root"; exit 77; }
[ "${GUARD_ISOLATED_TEST_MAC:-}" = 1 ] || { echo "这是维护者的故障注入脚本，会整体停用防火墙。只在隔离测试 Mac 上用 GUARD_ISOLATED_TEST_MAC=1 运行。"; exit 64; }
cd "$(dirname "$0")/.."; USER_NAME="${1:?}"; OUT="${2:?}"
id "$USER_NAME" >/dev/null 2>&1 || { echo "用户不存在"; exit 64; }
U() { sudo -u "$USER_NAME" "$@"; }
# 交付的报告由该用户自己创建和写入（root 不按这个路径做任何操作）：不覆盖已有文件，只有该用户可读写。
U /bin/sh -c 'umask 077; set -C; : > "$1"' sh "$OUT" 2>/dev/null || { echo "无法创建输出文件（可能已存在），请换一个新路径"; exit 73; }
# 过程记录写在 root 独占（0700）、随机命名的目录里，结束时一次性交给该用户写进报告。
umask 077
WORK="$(mktemp -d /private/var/tmp/guard-fault.XXXXXXXX)" || exit 73
# 抓包要给以该用户身份运行的 usb.py 读：单独放一个随机目录，只对该用户的主组开放读取。
SHARE="$(mktemp -d /private/var/tmp/guard-fault-pcap.XXXXXXXX)" || exit 73
chgrp "$(id -g "$USER_NAME")" "$SHARE"; chmod 750 "$SHARE"
REPORT="$WORK/report"; : > "$REPORT"
log() { echo "$*" >> "$REPORT"; }
# 报告里只留出口地址的前两段，避免把完整公网 IP 写进可能被分享的文件。
mask() { sed -E 's/^([0-9]+\.[0-9]+)\.[0-9]+\.[0-9]+$/\1.x.x/' <<<"${1:-无}"; }
R=/Library/PrivilegedHelperTools/AppNetworkGuard/guardrun
N() { U /usr/bin/python3 "$PWD/acceptance/netd.py" "$@" 2>/dev/null; }
ST() { N status | sed -E 's/.*"state": "([a-z]+)".*/\1/'; }
RE() { N status | sed -nE 's/.*"reason": "([a-z_]+)".*/\1/p'; }
IPOF() { grep -oE 'ip=[0-9.]+' | head -1 | cut -c4-; }
CONTROL() { curl -4 -q -s -m 8 https://1.1.1.1/cdn-cgi/trace | IPOF; }
USB="$(networksetup -listallhardwareports | awk '/Hardware Port: iPhone USB/{getline;print $2}')"; DEF="$(route -n get 1.1.1.1 | awk '/interface:/{print $2}')"
E_DEF="$(CONTROL)"; E_USB="$(curl -4 -q -s -m 8 --interface "if!${USB}" https://1.1.1.1/cdn-cgi/trace | IPOF)"
PASS=0; FAIL=0
ok() { if [ "$2" = 1 ]; then PASS=$((PASS+1)); log "通过 $1 ${3:-}"; else FAIL=$((FAIL+1)); log "失败 $1 ${3:-}"; fi; }
DUMP="$SHARE/fault.pcap"; ( umask 027; exec tcpdump -i "$DEF" -n -U -w "$DUMP" 2>/dev/null ) & TD=$!
finish() {
  kill -9 "$TD" 2>/dev/null; ifconfig "$USB" up; N terminate >/dev/null
  log "共通过 ${PASS} 失败 ${FAIL}"; log END
  U /bin/sh -c 'cat > "$1"' sh "$OUT" < "$REPORT" || echo "报告没能写入 $OUT"
  rm -rf "$WORK" "$SHARE"
  [ "$FAIL" = 0 ] && [ "$PASS" -gt 0 ] && exit 0 || exit 1
}
trap finish EXIT
log "USB ${USB} $(mask "$E_USB")  默认 ${DEF} $(mask "$E_DEF")"
[ -n "$E_USB" ] && [ -n "$E_DEF" ] && [ "$E_USB" != "$E_DEF" ] || { FAIL=$((FAIL+1)); log "失败 前提：两条线路必须都在线且出口不同"; exit 1; }
cat > "$WORK/hold.py" <<'P'
# 受保护组内的持续探针：每 0.15 秒尝试一次新连接，只连 1.0.0.2（测试专用目标），记录公网看到的来源。
import socket, ssl, sys, time
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
end = time.time() + float(sys.argv[1])
while time.time() < end:
    try:
        s = socket.create_connection(("1.0.0.2", 443), 1.5); t = ctx.wrap_socket(s, server_hostname="cloudflare-dns.com")
        t.settimeout(1.5); t.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare-dns.com\r\nConnection: close\r\n\r\n"); d = b""
        while True:
            p = t.recv(4096)
            if not p: break
            d += p
        print([l for l in d.decode().split() if l.startswith("ip=")][0][3:], flush=True); t.close()
    except Exception as e: print("ERR", getattr(e, "errno", None), flush=True)
    time.sleep(0.15)
P
# 探针脚本由 root 打开后作为标准输入交给以该用户身份运行的 python，该用户不需要能读这个目录。
hold() { U env GUARD_CONFINE= $R /usr/bin/python3 - "$1" < "$WORK/hold.py" > "$WORK/hold.$2" 2>&1 & HP=$!; sleep 2; }
result() { # 统计探针：USB / 默认 / 失败次数
  wait $HP 2>/dev/null; echo "USB=$(grep -c "^${E_USB}\$" "$WORK/hold.$1") 默认=$(grep -c "^${E_DEF}\$" "$WORK/hold.$1") 失败=$(grep -c ERR "$WORK/hold.$1")"; }
# 读抓包失败时返回 ERR，不能当成 0 个包。
pkts() { local out; out="$(tcpdump -n -r "$DUMP" "$@" 2>/dev/null)" || { echo ERR; return; }; [ -z "$out" ] && echo 0 || wc -l <<<"$out" | tr -d ' '; }
leak() { pkts host 1.0.0.2; }
same() { [ "$1" != ERR ] && [ "$2" != ERR ] && [ "$1" = "$2" ]; }
delta() { case "$1$2" in *ERR*) echo "读取失败";; *) echo $(( $2 - $1 ));; esac; }
# 本项目三组锚点必须能读出来且为空；读不出来记为失败。
anchors_empty() { local a r; for a in 300.AppNetworkGuard 301.AppNetworkGuardSockets 302.AppNetworkGuardService; do
  r="$(pfctl -a "com.apple/$a" -sr 2>/dev/null)" || return 1; [ -z "$r" ] || return 1; done
  r="$(pfctl -a com.apple/300.AppNetworkGuard -sn 2>/dev/null)" || return 1; [ -z "$r" ]; }

# 正向对照：保护外的程序从默认线路访问一次，抓包里必须看得到，否则后面的“0 包”没有意义。
sleep 1; CONTROL >/dev/null; sleep 1; P=$(pkts host 1.1.1.1)
ok "F0 抓包正向对照" $([ "$P" != ERR ] && [ "$P" -gt 0 ] && echo 1 || echo 0) "[默认线路对照包 $P]"
[ "$P" != ERR ] && [ "$P" -gt 0 ] || { log "抓包不可用，后续结果无效，到此为止"; exit 1; }
arm() { N arm "$USB" claude.ai -dns > /dev/null; [ "$(ST)" = armed ]; }

arm; ok "F0 生效" $([ "$(ST)" = armed ] && echo 1 || echo 0)
L0=$(leak); hold 8 1; pkill -9 -x guardnetd; sleep 0.3; C=$(CONTROL); sleep 3; S=$(ST); X=$(RE); RESULT=$(result 1); L1=$(leak)
ok "F1 强杀守护进程：自动重启并转为断网" $([ "$S" = blocked ] && echo 1 || echo 0) "[$S/$X]"
ok "F1 期间没有走默认线路" $(same "$L1" "$L0" && [ "${RESULT#*默认=0}" != "$RESULT" ] && echo 1 || echo 0) "[$RESULT 默认线路包=$(delta "$L0" "$L1")]"
ok "F1 期间其他应用正常" $([ "$C" = "$E_DEF" ] && echo 1 || echo 0)
N terminate >/dev/null; arm; L0=$(leak); hold 7 2; pkill -9 -x guardrelay; sleep 2; S=$(ST); X=$(RE); RESULT=$(result 2); L1=$(leak)
ok "F2 转发器崩溃：转为断网" $([ "$S" = blocked ] && echo 1 || echo 0) "[$S/$X]"; ok "F2 没有走默认线路" $(same "$L1" "$L0" && echo 1 || echo 0) "[$RESULT 默认线路包=$(delta "$L0" "$L1")]"
N terminate >/dev/null; arm; L0=$(leak); hold 9 3; ifconfig "$USB" down; sleep 1; S=$(ST); X=$(RE); C=$(CONTROL); sleep 2; ifconfig "$USB" up
for i in 1 2 3 4 5 6 7 8 9 10; do [ -n "$(ipconfig getifaddr "$USB")" ] && break; sleep 1; done; sleep 1; S2=$(ST); RESULT=$(result 3); L1=$(leak)
ok "F3 USB 掉线：1 秒内转为断网" $([ "$S" = blocked ] && echo 1 || echo 0) "[$S/$X]"; ok "F3 没有走默认线路" $(same "$L1" "$L0" && echo 1 || echo 0) "[$RESULT 默认线路包=$(delta "$L0" "$L1")]"
ok "F3 掉线期间其他应用正常" $([ "$C" = "$E_DEF" ] && echo 1 || echo 0); ok "F3 重新连上不会自动恢复" $([ "$S2" = blocked ] && echo 1 || echo 0) "[$S2]"
N terminate >/dev/null; arm; L0=$(leak); hold 9 4; pfctl -q -a com.apple/300.AppNetworkGuard -F rules; sleep 4; S=$(ST); RESULT=$(result 4); L1=$(leak)
ok "F4 规则被其他程序清空：立即断网并报告" $([ "$S" = blocked ] && [ "$(RE)" = rules_tampered ] && pfctl -a com.apple/300.AppNetworkGuard -sr 2>/dev/null | grep -q 'block return out quick all group' && echo 1 || echo 0) "[$RESULT 空窗期默认线路包=$(delta "$L0" "$L1")]"
N terminate >/dev/null; arm; L0=$(leak); hold 9 5; pfctl -q -d; sleep 4; S=$(ST); RESULT=$(result 5); L1=$(leak)
ok "F5 防火墙被整体关闭：立即断网并报告" $([ "$S" = blocked ] && pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' && echo 1 || echo 0) "[$RESULT 空窗期默认线路包=$(delta "$L0" "$L1")]"
N terminate >/dev/null
if [ "${3:-}" != quick ]; then
  U /usr/bin/python3 "$PWD/acceptance/usb.py" --claude --pcap-file "$DUMP" >> "$REPORT" 2>&1; NESTED=$?
  ok "F7 完整自动验收（usb.py）" $([ "$NESTED" = 0 ] && echo 1 || echo 0) "[退出码 $NESTED]"
fi
ok "F6 结束后空闲" $([ "$(ST)" = idle ] && echo 1 || echo 0); ok "F6 三组锚点和 NAT 已确认清空" $(anchors_empty && echo 1 || echo 0)
