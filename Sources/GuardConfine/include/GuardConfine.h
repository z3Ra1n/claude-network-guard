#ifndef GUARD_CONFINE_H
#define GUARD_CONFINE_H

// 对当前进程（及其子进程）套上进程级限制。成功返回 0。
// updater：唯一可以请系统代跑后台任务的程序（Claude 主程序装更新用），不需要时传 NULL。
int guard_confine(const char *frameworks, int locked, const char *updater);

#endif
