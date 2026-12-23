// guardflows
// 告诉后台：是哪个程序在连指定的地址段。拦下保护外的连接时，靠它认出是谁。
// 只读系统的连接统计（nettop 用的同一套），不读内容，不发包，不改任何设置；连往别处的连接不报告、不记录。
// 要以 root 运行才看得到所有用户的程序：没有特权时，系统只给看自己这个用户的，而且不报错。
// guardflows as <uid>：换成这个普通用户去看。root 也看不全时的退路，只看得到他自己的程序。
// 这是系统的私有接口：哪天没有了就直接退出，后台只是认不出名字，拦截不受影响。
//
// guardflows knock <uid> <地址>
// 换成这个普通用户去连一下（文档专用的假地址），两秒半后关掉。后台用它确认：普通软件的连接，开着的、关掉的都看得到。
//
// 输入：一行一组地址段，空格隔开。每来一行就换成这组，并把连着它们的连接重报一遍；输入关闭（后台退出）时结束。
// 输出（制表符分隔）：
//   ready（第一组地址段已经生效）
//   flow 编号 tcp|udp 对方地址 端口 网卡 进程号 替谁连的进程号 TCP状态 程序名
//   gone 编号

#include <CoreFoundation/CoreFoundation.h>
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <net/if.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef void *Manager;
typedef void *Source;

struct address { int family; uint8_t bytes[16]; };
struct block { struct address base; int bits; };

enum { LIMIT = 512 };
static struct block blocks[LIMIT];  // 只在 guard.flows 队列上读写
static int blockCount = 0;

static bool parse(const char *text, struct address *out) {
    memset(out, 0, sizeof(*out));
    out->family = strchr(text, ':') ? AF_INET6 : AF_INET;
    return inet_pton(out->family, text, out->bytes) == 1;
}

static bool wanted(const struct address *address) {
    for (int i = 0; i < blockCount; i++) {
        const struct block *block = &blocks[i];
        if (block->base.family != address->family) continue;
        int whole = block->bits / 8, rest = block->bits % 8;
        if (memcmp(block->base.bytes, address->bytes, (size_t)whole)) continue;
        if (!rest || !((block->base.bytes[whole] ^ address->bytes[whole]) >> (8 - rest))) return true;
    }
    return false;
}

static int read_blocks(char *line, struct block *out) {
    int count = 0;
    for (char *rest = line, *word; count < LIMIT && (word = strsep(&rest, " \r\n"));) {
        char *slash = strchr(word, '/');
        if (slash) *slash = 0;
        struct block block;
        if (!parse(word, &block.base)) continue;
        int full = block.base.family == AF_INET ? 32 : 128;
        block.bits = slash ? atoi(slash + 1) : full;
        if (block.bits >= 0 && block.bits <= full) out[count++] = block;
    }
    return count;
}

static bool number(CFDictionaryRef info, CFStringRef key, long long *out) {
    CFTypeRef value = CFDictionaryGetValue(info, key);
    return value && CFGetTypeID(value) == CFNumberGetTypeID() && CFNumberGetValue(value, kCFNumberLongLongType, out);
}

static void text(CFDictionaryRef info, CFStringRef key, char *out, size_t size) {
    CFTypeRef value = CFDictionaryGetValue(info, key);
    if (!value || CFGetTypeID(value) != CFStringGetTypeID() || !CFStringGetCString(value, out, (CFIndex)size, kCFStringEncodingUTF8)) strlcpy(out, "-", size);
    for (char *c = out; *c; c++) if ((unsigned char)*c < 32) *c = ' ';
    if (!*out) strlcpy(out, "-", size);
}

static bool remote(CFDictionaryRef info, struct address *out, int *port) {
    CFTypeRef value = CFDictionaryGetValue(info, CFSTR("remoteAddress"));
    if (!value || CFGetTypeID(value) != CFDataGetTypeID()) return false;
    union { struct sockaddr any; struct sockaddr_in v4; struct sockaddr_in6 v6; } address = {0};
    size_t length = (size_t)CFDataGetLength(value);
    memcpy(&address, CFDataGetBytePtr(value), length < sizeof(address) ? length : sizeof(address));
    memset(out, 0, sizeof(*out));
    if (length >= sizeof(address.v4) && address.any.sa_family == AF_INET) {
        out->family = AF_INET;
        memcpy(out->bytes, &address.v4.sin_addr, 4);
        *port = ntohs(address.v4.sin_port);
        return true;
    }
    if (length < sizeof(address.v6) || address.any.sa_family != AF_INET6) return false;
    bool mapped = IN6_IS_ADDR_V4MAPPED(&address.v6.sin6_addr);
    out->family = mapped ? AF_INET : AF_INET6;
    memcpy(out->bytes, address.v6.sin6_addr.s6_addr + (mapped ? 12 : 0), mapped ? 4 : 16);
    *port = ntohs(address.v6.sin6_port);
    return true;
}

static void describe(unsigned long long id, CFDictionaryRef info, bool *shown) {
    struct address peer;
    int port = 0;
    if (!info || CFGetTypeID(info) != CFDictionaryGetTypeID() || !remote(info, &peer, &port) || !wanted(&peer)) return;
    char address[INET6_ADDRSTRLEN] = "", provider[32], state[32], name[128], interface[IF_NAMESIZE] = "-";
    long long pid = 0, owner = 0, index = 0;
    if (!number(info, CFSTR("processID"), &pid) || !inet_ntop(peer.family, peer.bytes, address, sizeof(address))) return;
    number(info, CFSTR("epid"), &owner);
    text(info, CFSTR("provider"), provider, sizeof(provider));
    text(info, CFSTR("TCPState"), state, sizeof(state));
    text(info, CFSTR("processName"), name, sizeof(name));
    if (number(info, CFSTR("interface"), &index) && index > 0 && !if_indextoname((unsigned)index, interface)) strlcpy(interface, "-", sizeof(interface));
    printf("flow\t%llu\t%s\t%s\t%d\t%s\t%lld\t%lld\t%s\t%s\n", id, strncmp(provider, "TCP", 3) ? "udp" : "tcp", address, port, interface, pid, owner, state, name);
    fflush(stdout);
    *shown = true;
}

static bool become(const char *user) {
    if (geteuid() != 0) return true;
    uid_t uid = (uid_t)strtoul(user, NULL, 10);
    struct passwd *entry = uid ? getpwuid(uid) : NULL;
    gid_t gid = entry ? entry->pw_gid : 0;
    return gid && !setgroups(1, &gid) && !setgid(gid) && !setuid(uid) && geteuid() != 0;
}

static int knock(const char *user, const char *target) {
    if (!become(user)) return 77;
    struct sockaddr_in to = {.sin_len = sizeof(to), .sin_family = AF_INET, .sin_port = htons(9)};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || inet_pton(AF_INET, target, &to.sin_addr) != 1) return 65;
    fcntl(fd, F_SETFL, O_NONBLOCK);
    connect(fd, (struct sockaddr *)&to, sizeof(to));
    usleep(2500000);
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "knock")) return knock(argv[2], argv[3]);
    if (argc == 3 && !strcmp(argv[1], "as")) { if (!become(argv[2])) return 77; }
    else if (argc != 1) return 64;
    void *library = dlopen("/System/Library/PrivateFrameworks/NetworkStatistics.framework/NetworkStatistics", RTLD_NOW);
    if (!library) return 69;
#define LOAD(result, name, ...) result (*name)(__VA_ARGS__) = (result (*)(__VA_ARGS__))dlsym(library, #name); if (!name) return 69
    LOAD(Manager, NStatManagerCreate, CFAllocatorRef, dispatch_queue_t, void (^)(Source, void *));
    LOAD(int, NStatManagerAddAllTCPWithFilter, Manager, uint64_t, uint64_t);
    LOAD(int, NStatManagerAddAllUDPWithFilter, Manager, uint64_t, uint64_t);
    LOAD(void, NStatManagerQueryAllSourcesDescriptions, Manager, void (^)(void));
    LOAD(void, NStatSourceSetDescriptionBlock, Source, void (^)(CFDictionaryRef));
    LOAD(void, NStatSourceSetRemovedBlock, Source, void (^)(void));

    dispatch_queue_t queue = dispatch_queue_create("guard.flows", DISPATCH_QUEUE_SERIAL);
    __block unsigned long long next = 0;
    // 连接还开着时，系统要问才给详情；关闭时会自己报一次，所以再短的连接也看得到。
    Manager manager = NStatManagerCreate(kCFAllocatorDefault, queue, ^(Source source, void *unused) {
        (void)unused;
        unsigned long long id = ++next;
        __block bool shown = false;
        NStatSourceSetDescriptionBlock(source, ^(CFDictionaryRef info) { describe(id, info, &shown); });
        NStatSourceSetRemovedBlock(source, ^{ if (shown) { printf("gone\t%llu\n", id); fflush(stdout); } });
    });
    if (!manager) return 70;
    NStatManagerAddAllTCPWithFilter(manager, 0, 0);
    NStatManagerAddAllUDPWithFilter(manager, 0, 0);
    char *line = NULL;
    size_t capacity = 0;
    static struct block fresh[LIMIT];
    __block bool announced = false;
    while (getline(&line, &capacity, stdin) > 0) {
        int count = read_blocks(line, fresh);
        dispatch_sync(queue, ^{
            memcpy(blocks, fresh, sizeof(blocks));
            blockCount = count;
            if (!announced) { announced = true; puts("ready"); fflush(stdout); }
        });
        NStatManagerQueryAllSourcesDescriptions(manager, ^{});
    }
    _exit(0);
}
