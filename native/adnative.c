#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include <stdint.h>
#include <string.h>
#include <netdb.h>
#include <sys/socket.h>
#include <jni.h>
#include <dlfcn.h>
#include <stdio.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <android/log.h>
#include <errno.h>
#include <stdatomic.h>
#include <ctype.h>

#define TAG "AdBlockNative"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)

/* LSPosed Native API (libxposed) */
typedef int (*HookFunType)(void *func, void *replace, void **backup);
typedef int (*UnhookFunType)(void *func);
typedef void (*NativeOnModuleLoaded)(const char *name, void *handle);
typedef struct {
    uint32_t version;
    HookFunType hook_func;
    UnhookFunType unhook_func;
} NativeAPIEntries;

static HookFunType g_hook_func = 0;
static int g_hook_ret = -999;
static int g_hook_ret2 = -999;
/* M5: 每个 Hook 的 ret 都记录，诊断完整明示，不假完整 */
static int g_hook_ret_connect = -999;
static int g_hook_ret_sendto = -999;
static int g_hook_ret_send = -999;
static int g_hook_ret_gethostbyname = -999;
static JavaVM *g_vm = 0;
static jobject g_self = 0;
static jmethodID g_on_host = 0;
static jmethodID g_on_diag = 0;

typedef int (*getaddrinfo_t)(const char *, const char *,
                             const struct addrinfo *, struct addrinfo **);
static getaddrinfo_t orig_getaddrinfo = 0;

/* S1: 共用有界 DNS QNAME 解析。label 1..63、总长不越界、压缩指针放弃、
   字符集校验，畸形包返回 0 不写出 name 之外。 */
static int parse_dns_name(const unsigned char *p, size_t len,
                          char *name, size_t name_cap) {
    size_t pos = 12, out = 0;
    if (!p || len <= 12 || name_cap < 2) return 0;
    name[0] = 0;
    while (pos < len) {
        unsigned label = p[pos++];
        if (label == 0) break;
        if (label > 63) return 0;              /* 含压缩指针 0xC0 */
        if (pos + label > len) return 0;
        if (out + (out ? 1 : 0) + label + 1 >= name_cap) return 0;
        for (unsigned i = 0; i < label; i++) {
            unsigned char c = p[pos + i];
            if (!isalnum(c) && c != '-' && c != '_') return 0;
        }
        if (out) name[out++] = '.';
        memcpy(name + out, p + pos, label);
        out += label;
        pos += label;
    }
    if (out == 0 || pos > len) return 0;
    name[out] = 0;
    return 1;
}

/* S2: getaddrinfo 结果 IP -> 域名缓存，connect 才能按域名判屏蔽 */
#define IP_CACHE_SIZE 128
static char g_ip_cache_ip[IP_CACHE_SIZE][64];
static char g_ip_cache_host[IP_CACHE_SIZE][256];
static long g_ip_cache_at[IP_CACHE_SIZE]; /* v0.41: TTL 防共享IP误拦 */
static atomic_int g_ip_cache_next = 0;
static pthread_mutex_t g_ip_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static void ip_cache_put(const char *ip, const char *host) {
    if (!ip || !host || !ip[0] || !host[0]) return;
    pthread_mutex_lock(&g_ip_cache_mu);
    for (int i = 0; i < IP_CACHE_SIZE; i++) {
        if (!strcmp(g_ip_cache_ip[i], ip)) {
            /* v0.41: 同IP不同域名=共享CDN，标歧义(空)不按错域名误拦；
               同域名刷新时间 */
            if ((long)time(NULL) - g_ip_cache_at[i] > 120) {
                snprintf(g_ip_cache_host[i], 256, "%s", host);
                g_ip_cache_at[i] = (long)time(NULL);
            } else if (!g_ip_cache_host[i][0]) {
                /* 歧义期不刷新时间，到期后上分支恢复 */
            } else if (strcmp(g_ip_cache_host[i], host)) {
                g_ip_cache_host[i][0] = 0;
                g_ip_cache_at[i] = (long)time(NULL);
            } else {
                g_ip_cache_at[i] = (long)time(NULL);
            }
            pthread_mutex_unlock(&g_ip_cache_mu);
            return;
        }
    }
    int idx = atomic_fetch_add(&g_ip_cache_next, 1) % IP_CACHE_SIZE;
    snprintf(g_ip_cache_ip[idx], 64, "%s", ip);
    snprintf(g_ip_cache_host[idx], 256, "%s", host);
    g_ip_cache_at[idx] = (long)time(NULL);
    pthread_mutex_unlock(&g_ip_cache_mu);
}
static int ip_cache_get(const char *ip, char *host, size_t cap) {
    int found = 0;
    pthread_mutex_lock(&g_ip_cache_mu);
    for (int i = 0; i < IP_CACHE_SIZE; i++) {
        if (g_ip_cache_ip[i][0] && !strcmp(g_ip_cache_ip[i], ip)) {
            /* v0.41: 超120秒过期/歧义空host 都不判屏蔽 */
            if (g_ip_cache_host[i][0]
                    && (long)time(NULL) - g_ip_cache_at[i] <= 120) {
                snprintf(host, cap, "%s", g_ip_cache_host[i]);
                found = 1;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_ip_cache_mu);
    return found;
}
static void cache_addrinfo(const char *host, struct addrinfo *res) {
    if (!host || !res) return;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        char ip[64] = {0};
        if (ai->ai_family == AF_INET && ai->ai_addr) {
            inet_ntop(AF_INET,
                      &((struct sockaddr_in *)ai->ai_addr)->sin_addr,
                      ip, sizeof(ip));
        } else if (ai->ai_family == AF_INET6 && ai->ai_addr) {
            inet_ntop(AF_INET6,
                      &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr,
                      ip, sizeof(ip));
        }
        if (ip[0]) ip_cache_put(ip, host);
    }
}

static int java_on_host(const char *host) {
    if (!g_vm || !g_self || !g_on_host) return 0;
    JNIEnv *env = 0;
    int attached = 0;
    if ((*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, 0) != JNI_OK) return 0;
        attached = 1;
    }
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    /* NewStringUTF 只喂可打印 ASCII，非法字节直接放弃上报 */
    for (const unsigned char *c = (const unsigned char *)host; *c; c++) {
        if (*c < 33 || *c > 126) {
            if (attached) (*g_vm)->DetachCurrentThread(g_vm);
            return 0;
        }
    }
    jstring s = (*env)->NewStringUTF(env, host);
    if (!s) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        if (attached) (*g_vm)->DetachCurrentThread(g_vm);
        return 0;
    }
    jboolean blocked = (*env)->CallBooleanMethod(env, g_self, g_on_host, s);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    (*env)->DeleteLocalRef(env, s);
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
    return blocked ? 1 : 0;
}

static int proxy_getaddrinfo(const char *node, const char *service,
                             const struct addrinfo *hints,
                             struct addrinfo **res) {
    if (node && node[0]) {
        LOGI("getaddrinfo: %s", node);
        if (java_on_host(node)) return EAI_NONAME;
    }
    if (!orig_getaddrinfo) return EAI_FAIL;
    int ret = orig_getaddrinfo(node, service, hints, res);
    if (ret == 0 && node && res) cache_addrinfo(node, *res);
    return ret;
}

typedef int (*getaddrinfofornet_t)(const char *, const char *,
                                   const struct addrinfo *,
                                   unsigned, unsigned, struct addrinfo **);
static getaddrinfofornet_t orig_getaddrinfofornet = 0;
static int proxy_getaddrinfofornet(const char *node, const char *service,
                                   const struct addrinfo *hints,
                                   unsigned netid, unsigned mark,
                                   struct addrinfo **res) {
    if (node && node[0]) {
        LOGI("android_getaddrinfofornet: %s", node);
        if (java_on_host(node)) return EAI_NONAME;
    }
    if (!orig_getaddrinfofornet) return EAI_FAIL;
    int ret = orig_getaddrinfofornet(node, service, hints, netid, mark, res);
    if (ret == 0 && node && res) cache_addrinfo(node, *res);
    return ret;
}


static void frag_reset(int fd); /* M13 分片缓冲，定义见 send 段 */
/* connect：记录目标 IP:端口（直连 IP 也能看到） */
typedef int (*connect_t)(int, const struct sockaddr *, socklen_t);
static connect_t orig_connect = 0;
static int proxy_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    frag_reset(fd); /* M13: fd 复用时清掉旧连接的分片残留 */
    if (addr && len >= sizeof(sa_family_t) && ((addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) || (addr->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)))) {
        char ip[64] = {0};
        int port = 0;
        if (addr->sa_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)addr;
            inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
            port = ntohs(sin->sin_port);
        } else {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;
            inet_ntop(AF_INET6, &sin6->sin6_addr, ip, sizeof(ip));
            port = ntohs(sin6->sin6_port);
        }
        char host[256] = {0};
        int mapped = ip_cache_get(ip, host, sizeof(host));
        LOGI("connect: %s:%d host=%s", ip, port, mapped ? host : "(unknown)");
        /* S2: 命中屏蔽真拦截。优先按映射域名判，其次按纯 IP 规则判
           （上报纯 IP 而非 ip:port，规则才能匹配）。 */
        if (mapped && java_on_host(host)) { errno = ECONNREFUSED; return -1; }
        if (java_on_host(ip)) { errno = ECONNREFUSED; return -1; }
    }
    if (!orig_connect) { errno = ENOSYS; return -1; }
    return orig_connect(fd, addr, len);
}

/* sendto：解析 UDP 53 的 DNS 查询域名（自带 DNS 也能抓） */
typedef ssize_t (*sendto_t)(int, const void *, size_t, int,
                            const struct sockaddr *, socklen_t);
static sendto_t orig_sendto = 0;
static ssize_t proxy_sendto(int fd, const void *buf, size_t len, int flags,
                            const struct sockaddr *addr, socklen_t alen) {
    int is_dns = 0;
    if (addr && alen >= sizeof(struct sockaddr_in) && addr->sa_family == AF_INET)
        is_dns = ntohs(((struct sockaddr_in *)addr)->sin_port) == 53;
    else if (addr && alen >= sizeof(struct sockaddr_in6) && addr->sa_family == AF_INET6)
        is_dns = ntohs(((struct sockaddr_in6 *)addr)->sin6_port) == 53;
    if (is_dns && buf && len > 12) {
        char name[256] = {0};
        if (parse_dns_name((const unsigned char *)buf, len,
                           name, sizeof(name))) {
            LOGI("dns query: %s", name);
            /* S2: 命中屏蔽丢包（假装已发送），自带 DNS 也拦得住 */
            if (java_on_host(name)) return (ssize_t)len;
        }
    }
    if (!orig_sendto) { errno = ENOSYS; return -1; }
    return orig_sendto(fd, buf, len, flags, addr, alen);
}

typedef struct hostent *(*gethostbyname_t)(const char *);
static gethostbyname_t orig_gethostbyname = 0;
static struct hostent *proxy_gethostbyname(const char *name) {
    if (name && name[0]) {
        LOGI("gethostbyname: %s", name);
        if (java_on_host(name)) { h_errno = HOST_NOT_FOUND; return 0; }
    }
    if (!orig_gethostbyname) { h_errno = NETDB_INTERNAL; return 0; }
    return orig_gethostbyname(name);
}


/* send：解析 TLS SNI / HTTP Host / DNS 查询（connected UDP） */
typedef ssize_t (*send_t)(int, const void *, size_t, int);
static send_t orig_send = 0;
static int report_host(const char *host) {
    if (host && host[0]) { LOGI("sni/host: %s", host); return java_on_host(host); }
    return 0;
}
/*PROBE-FRAG-BEGIN*/
/* M3/M13: 有界解析 + per-fd 分片拼头。纯逻辑段，探针直接抽取测试。
   缓冲上限 FRAG_CAP，超限丢弃；槽位满时轮转淘汰最旧槽。 */
#define FRAG_SLOTS 16
#define FRAG_CAP 16384
typedef struct {
    int fd;          /* -1 空槽 */
    int kind;        /* 1=HTTP 头 2=TLS ClientHello */
    size_t len;
    unsigned char buf[FRAG_CAP];
} frag_slot;
static frag_slot g_frag[FRAG_SLOTS];
static int g_frag_init = 0;
static int g_frag_evict = 0;
static pthread_mutex_t g_frag_mu = PTHREAD_MUTEX_INITIALIZER;

static void frag_ensure_init_locked(void) {
    if (g_frag_init) return;
    for (int i = 0; i < FRAG_SLOTS; i++) g_frag[i].fd = -1;
    g_frag_init = 1;
}
static frag_slot *frag_find_locked(int fd) {
    frag_ensure_init_locked();
    for (int i = 0; i < FRAG_SLOTS; i++)
        if (g_frag[i].fd == fd) return &g_frag[i];
    return 0;
}
static void frag_reset(int fd) {
    pthread_mutex_lock(&g_frag_mu);
    frag_slot *s = frag_find_locked(fd);
    if (s) { s->fd = -1; s->len = 0; s->kind = 0; }
    pthread_mutex_unlock(&g_frag_mu);
}
/* 有界大小写不敏感查找，绝不读出 len 之外（M3） */
static const unsigned char *find_ci(const unsigned char *p, size_t len,
                                    const char *needle) {
    size_t n = strlen(needle);
    if (n == 0 || len < n) return 0;
    for (size_t i = 0; i + n <= len; i++) {
        size_t j = 0;
        while (j < n && tolower(p[i + j]) == tolower((unsigned char)needle[j])) j++;
        if (j == n) return p + i;
    }
    return 0;
}
static int http_method_start(const unsigned char *p, size_t len) {
    static const char *methods[] = {"GET ", "POST ", "PUT ", "DELETE ",
                                    "HEAD ", "PATCH ", "OPTIONS ", 0};
    for (int i = 0; methods[i]; i++) {
        size_t n = strlen(methods[i]);
        size_t cmp = len < n ? len : n;
        if (cmp > 0 && !memcmp(p, methods[i], cmp)) return 1;
    }
    return 0;
}
static int http_head_complete(const unsigned char *p, size_t len) {
    if (len < 4) return 0;
    for (size_t i = 0; i + 3 < len; i++)
        if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n')
            return 1;
    return 0;
}
static size_t tls_record_total(const unsigned char *p, size_t len) {
    if (len < 5) return 0;
    return 5 + (((size_t)p[3] << 8) | p[4]);
}
static int frag_is_complete(int kind, const unsigned char *p, size_t len) {
    if (kind == 1) return http_head_complete(p, len);
    if (kind == 2) {
        size_t total = tls_record_total(p, len);
        return total > 0 && len >= total;
    }
    return 0;
}
/* 返回 1=已拼完整（拷入 out），0=已缓冲等下一分片，-1=非分片目标/超限丢弃 */
static int frag_offer(int fd, const unsigned char *p, size_t len,
                      unsigned char *out, size_t out_cap,
                      size_t *out_len, int *kind_out) {
    if (!p || len == 0 || !out || out_cap == 0) return -1;
    pthread_mutex_lock(&g_frag_mu);
    frag_slot *s = frag_find_locked(fd);
    if (s) {
        size_t room = FRAG_CAP - s->len;
        size_t take = len < room ? len : room;
        memcpy(s->buf + s->len, p, take);
        s->len += take;
        if (frag_is_complete(s->kind, s->buf, s->len)) {
            size_t n = s->len < out_cap ? s->len : out_cap;
            memcpy(out, s->buf, n);
            *out_len = n;
            *kind_out = s->kind;
            s->fd = -1; s->len = 0; s->kind = 0;
            pthread_mutex_unlock(&g_frag_mu);
            return 1;
        }
        if (take < len || s->len >= FRAG_CAP) {
            /* 超上限仍未拼完：丢弃缓冲，不无限增长 */
            s->fd = -1; s->len = 0; s->kind = 0;
            pthread_mutex_unlock(&g_frag_mu);
            return -1;
        }
        pthread_mutex_unlock(&g_frag_mu);
        return 0;
    }
    int kind = 0;
    if (http_method_start(p, len)) kind = 1;
    else if (len >= 2 && p[0] == 0x16 && p[1] == 0x03) kind = 2;
    if (!kind) { pthread_mutex_unlock(&g_frag_mu); return -1; }
    if (frag_is_complete(kind, p, len)) {
        size_t n = len < out_cap ? len : out_cap;
        memcpy(out, p, n);
        *out_len = n;
        *kind_out = kind;
        pthread_mutex_unlock(&g_frag_mu);
        return 1;
    }
    if (len > FRAG_CAP) { pthread_mutex_unlock(&g_frag_mu); return -1; }
    s = frag_find_locked(-1);
    if (!s) s = &g_frag[(g_frag_evict = (g_frag_evict + 1) & 0x3fffffff) % FRAG_SLOTS]; /* 满则淘汰轮转槽 */
    s->fd = fd; s->kind = kind; s->len = len;
    memcpy(s->buf, p, len);
    pthread_mutex_unlock(&g_frag_mu);
    return 0;
}
/* 从完整 HTTP 头提取 Host（大小写不敏感，有界）。成功返回 1。 */
static int parse_http_host(const unsigned char *p, size_t len,
                           char *name, size_t cap) {
    const unsigned char *h = find_ci(p, len, "\r\nHost:");
    if (!h) return 0;
    const unsigned char *v = h + 7;
    const unsigned char *end = p + len;
    while (v < end && (*v == ' ' || *v == '\t')) v++;
    size_t i = 0;
    while (v + i < end && v[i] != '\r' && v[i] != '\n' && v[i] != ':'
           && v[i] > 32 && v[i] < 127 && i + 1 < cap) {
        name[i] = (char)v[i]; i++;
    }
    name[i] = 0;
    return i > 0;
}
/* 从 TLS ClientHello 提取 SNI，每步校验剩余长度（M3）。成功返回 1。 */
static int parse_tls_sni(const unsigned char *p, size_t len,
                         char *name, size_t cap) {
    if (len <= 12 || p[0] != 0x16 || p[1] != 0x03) return 0;
    size_t pos = 5 + 4 + 2 + 32;
    if (pos >= len) return 0;
    pos += 1 + p[pos];
    if (pos + 2 > len) return 0;
    size_t cs = ((size_t)p[pos] << 8) | p[pos + 1];
    pos += 2 + cs;
    if (pos >= len) return 0;
    pos += 1 + p[pos];
    if (pos + 2 > len) return 0;
    size_t ext_len = ((size_t)p[pos] << 8) | p[pos + 1];
    pos += 2;
    size_t ext_end = pos + ext_len;
    if (ext_end > len) ext_end = len;
    while (pos + 4 <= ext_end) {
        int type = (p[pos] << 8) | p[pos + 1];
        size_t elen = ((size_t)p[pos + 2] << 8) | p[pos + 3];
        if (pos + 4 + elen > ext_end) break;
        if (type == 0) {
            if (elen <= 5) return 0;
            size_t nlen = ((size_t)p[pos + 7] << 8) | p[pos + 8];
            if (nlen == 0 || nlen + 1 > cap
                    || pos + 9 + nlen > pos + 4 + elen
                    || pos + 9 + nlen > len) return 0;
            for (size_t i = 0; i < nlen; i++) {
                unsigned char c = p[pos + 9 + i];
                if (c <= 32 || c >= 127) return 0;
            }
            memcpy(name, p + pos + 9, nlen);
            name[nlen] = 0;
            return 1;
        }
        pos += 4 + elen;
    }
    return 0;
}
/*PROBE-FRAG-END*/
static ssize_t proxy_send(int fd, const void *buf, size_t len, int flags) {
    const unsigned char *p = (const unsigned char *)buf;
    int blocked = 0;
    /* M13: HTTP 头 / ClientHello 跨 send 分片时先拼再判。
       注意首分片已发出，命中屏蔽时拦的是后续分片（连接中途断开，
       服务端收不到完整头/握手）；单包完整时仍在发送前拦截。 */
    static _Thread_local unsigned char assembled[FRAG_CAP];
    size_t assembled_len = 0;
    int kind = 0;
    int fr = (len > 0 && p)
        ? frag_offer(fd, p, len, assembled, sizeof(assembled),
                     &assembled_len, &kind)
        : -1;
    if (fr == 1) {
        char name[256] = {0};
        int got = (kind == 1)
            ? parse_http_host(assembled, assembled_len, name, sizeof(name))
            : parse_tls_sni(assembled, assembled_len, name, sizeof(name));
        if (got) blocked = report_host(name);
    } else if (fr < 0 && p && len > 12 && len < 512
               && (p[2] & 0x80) == 0          /* QR=0 查询 */
               && p[4] == 0 && p[5] == 1      /* QDCOUNT=1 */
               && p[6] == 0 && p[7] == 0      /* ANCOUNT=0（M3 收紧启发式） */
               && p[8] == 0 && p[9] == 0
               && p[10] == 0 && p[11] == 0) {
        char name[256] = {0};
        if (parse_dns_name(p, len, name, sizeof(name)) && strchr(name, '.'))
            blocked = report_host(name);
    }
    /* S2: SNI/Host/DNS 命中屏蔽真拦截，不再只记录 */
    if (blocked) { frag_reset(fd); errno = ECONNRESET; return -1; }
    if (!orig_send) { errno = ENOSYS; return -1; }
    return orig_send(fd, buf, len, flags);
}


static void java_diag(const char *msg) {
    if (!g_vm || !g_self || !g_on_diag) { LOGI("diag: %s", msg); return; }
    JNIEnv *env = 0; int attached = 0;
    if ((*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, 0) != JNI_OK) return;
        attached = 1;
    }
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    {
        /* NewStringUTF 只喂可打印 ASCII + 常用空白，其余替换为 '.' */
        char clean[1024];
        size_t i = 0;
        for (; msg[i] && i + 1 < sizeof(clean); i++) {
            unsigned char c = (unsigned char)msg[i];
            clean[i] = (c >= 32 && c < 127) || c == '\n' || c == '\t'
                ? (char)c : '.';
        }
        clean[i] = 0;
        jstring s = (*env)->NewStringUTF(env, clean);
        if (!s) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); if (attached) (*g_vm)->DetachCurrentThread(g_vm); return; }
        (*env)->CallVoidMethod(env, g_self, g_on_diag, s);
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        (*env)->DeleteLocalRef(env, s);
    }
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
}

/* BoringSSL 明文 Hook 第1步：探测 libflutter 的 SSL 符号 */
typedef int (*ssl_rw_t)(void *, void *, int);
static ssl_rw_t orig_ssl_read = 0, orig_ssl_write = 0;
/* M6: SSL_get_servername 探到就用，给明文标注域名（比 send 解析可靠） */
typedef const char *(*ssl_get_servername_t)(const void *, int);
static ssl_get_servername_t g_ssl_get_servername = 0;
static void report_plain(const char *dir, void *ssl, const void *buf, int len) {
    if (len <= 0 || !buf) return;
    const char *sni = g_ssl_get_servername
        ? g_ssl_get_servername(ssl, 0) : 0;
    char msg[640];
    /* v0.41: 只报首行（请求/状态行），头与体含 Authorization/Cookie/
       token 不进诊断通道，导出复制不带凭据 */
    int n = 0;
    const unsigned char *bp = (const unsigned char *)buf;
    while (n < len && n < 200 && bp[n] != '\n' && bp[n] != '\r') n++;
    char text[401];
    memcpy(text, buf, n); text[n] = 0;
    /* v0.42: 首行 query 可能带 token，进诊断前抹掉 query 段，
       保留路径与 HTTP 版本：GET /a?token=x HTTP/1.1 -> GET /a?… HTTP/1.1 */
    {
        char *q = strchr(text, '?');
        if (q) {
            char *sp = strchr(q, ' ');
            if (sp) memmove(q + 1, sp, strlen(sp) + 1);
            else q[1] = 0;
            /* 插入省略号标记（UTF-8 3 字节，缓冲足够时） */
            size_t cur = strlen(text);
            if (cur + 3 < sizeof(text)) {
                memmove(q + 4, q + 1, cur - (size_t)(q + 1 - text) + 1);
                memcpy(q + 1, "\xE2\x80\xA6", 3);
            }
        }
    }
    for (int i = 0; i < n; i++) {
        unsigned char c = (unsigned char)text[i];
        if ((c < 32 && c != '\n' && c != '\r' && c != '\t') || c >= 127)
            text[i] = '.';
    }
    snprintf(msg, sizeof(msg), "明文%s %d字节 host=%s: %s",
             dir, len, sni ? sni : "(未知)", text);
    java_diag(msg);
}
static int proxy_ssl_read(void *ssl, void *buf, int num) {
    if (!orig_ssl_read) return -1;
    int ret = orig_ssl_read(ssl, buf, num);
    if (ret > 0) report_plain("接收", ssl, buf, ret);
    return ret;
}
static int proxy_ssl_write(void *ssl, void *buf, int num) {
    if (!orig_ssl_write) return -1;
    report_plain("发送", ssl, buf, num);
    return orig_ssl_write(ssl, buf, num);
}
/* S3: CAS 只装一次，轮询与 on_library_loaded 两路互斥 */
static atomic_int g_ssl_probe_state = 0;
static void probe_boringssl(void *handle) {
    if (!handle) return; /* M6: 无句柄不消费 CAS，留给真加载时再探 */
    int expected = 0;
    if (!atomic_compare_exchange_strong(&g_ssl_probe_state, &expected, 1)) {
        LOGI("probe_boringssl 已执行过，跳过防重复 Hook");
        return;
    }
    const char *names[] = {"SSL_read", "SSL_write", "SSL_get_servername",
                           "ssl_verify_peer_cert", 0};
    for (int i = 0; names[i]; i++) {
        void *sym = handle ? dlsym(handle, names[i]) : 0;
        char msg[160];
        snprintf(msg, sizeof(msg), "BoringSSL 探测 %s: %s",
                 names[i], sym ? "找到" : "未找到");
        java_diag(msg);
        if (sym && g_hook_func && !strcmp(names[i], "SSL_read")) {
            int r = g_hook_func(sym, (void *)proxy_ssl_read,
                                (void **)&orig_ssl_read);
            char m2[128];
            snprintf(m2, sizeof(m2), "Hook SSL_read ret=%d orig=%p",
                     r, (void *)orig_ssl_read);
            java_diag(m2);
            if (r != 0) orig_ssl_read = 0;
        }
        if (sym && !strcmp(names[i], "SSL_get_servername")) {
            g_ssl_get_servername = (ssl_get_servername_t)sym;
        }
        if (sym && g_hook_func && !strcmp(names[i], "SSL_write")) {
            int r = g_hook_func(sym, (void *)proxy_ssl_write,
                                (void **)&orig_ssl_write);
            char m2[128];
            snprintf(m2, sizeof(m2), "Hook SSL_write ret=%d orig=%p",
                     r, (void *)orig_ssl_write);
            java_diag(m2);
            if (r != 0) orig_ssl_write = 0;
        }
    }
    /* M5/M6: 明文通道是否真挂上，明示不假成功 */
    java_diag(orig_ssl_read && orig_ssl_write
        ? "BoringSSL 明文 Hook 已挂（SSL_read/SSL_write）"
        : "BoringSSL 明文未挂（符号未找到或 Hook 失败，Flutter 明文不可见）");
}


static atomic_int g_probed = 0;
static void *probe_thread(void *arg) {
    (void)arg;
    for (int i = 0; i < 600 && !atomic_load(&g_probed); i++) {
        void *h = dlopen("libflutter.so", RTLD_NOLOAD | RTLD_NOW);
        if (h && g_self) {
            atomic_store(&g_probed, 1);
            java_diag("libflutter 已加载，开始 BoringSSL 探测");
            probe_boringssl(h);
            dlclose(h); /* M6: RTLD_NOLOAD 句柄用完释放 */
            break;
        }
        sleep(1);
    }
    if (!atomic_load(&g_probed)) java_diag("libflutter 探测超时：未等到加载或回调未登记");
    return 0;
}

static void on_library_loaded(const char *name, void *handle) {
    (void)handle;
    LOGI("on_library_loaded: %s", name ? name : "(null)");
    if (name && strstr(name, "libflutter")) probe_boringssl(handle);
}

__attribute__((visibility("default"), used))
NativeOnModuleLoaded native_init(const NativeAPIEntries *entries) {
    static atomic_int init_once = 0;
    int expected_once = 0;
    if (!atomic_compare_exchange_strong(&init_once, &expected_once, 1)) {
        LOGI("native_init: 重复调用，跳过防递归 Hook");
        return on_library_loaded;
    }
    if (!entries) {
        LOGI("native_init: entries=null");
        return on_library_loaded;
    }
    g_hook_func = entries->hook_func;
    LOGI("native_init: version=%u hook_func=%p",
         entries->version, (void *)g_hook_func);
    if (!g_hook_func) {
        LOGI("native_init: hook_func=null，Native Hook 未挂");
        return on_library_loaded;
    }
    /* M5: 逐个记录 ret，失败清 orig，proxy 内 orig 为空返回错误不崩 */
    g_hook_ret = g_hook_func((void *)getaddrinfo,
                          (void *)proxy_getaddrinfo,
                          (void **)&orig_getaddrinfo);
    if (g_hook_ret != 0) orig_getaddrinfo = 0;
    LOGI("hook getaddrinfo ret=%d orig=%p", g_hook_ret,
         (void *)orig_getaddrinfo);
    g_hook_ret_connect = g_hook_func((void *)connect,
            (void *)proxy_connect, (void **)&orig_connect);
    if (g_hook_ret_connect != 0) orig_connect = 0;
    LOGI("hook connect ret=%d orig=%p", g_hook_ret_connect,
         (void *)orig_connect);
    g_hook_ret_sendto = g_hook_func((void *)sendto,
            (void *)proxy_sendto, (void **)&orig_sendto);
    if (g_hook_ret_sendto != 0) orig_sendto = 0;
    LOGI("hook sendto ret=%d orig=%p", g_hook_ret_sendto,
         (void *)orig_sendto);
    g_hook_ret_send = g_hook_func((void *)send,
            (void *)proxy_send, (void **)&orig_send);
    if (g_hook_ret_send != 0) orig_send = 0;
    LOGI("hook send ret=%d orig=%p", g_hook_ret_send, (void *)orig_send);
    g_hook_ret_gethostbyname = g_hook_func((void *)gethostbyname,
            (void *)proxy_gethostbyname, (void **)&orig_gethostbyname);
    if (g_hook_ret_gethostbyname != 0) orig_gethostbyname = 0;
    LOGI("hook gethostbyname ret=%d orig=%p", g_hook_ret_gethostbyname,
         (void *)orig_gethostbyname);
    void *fornet = dlsym(RTLD_DEFAULT, "android_getaddrinfofornet");
    if (fornet) {
        g_hook_ret2 = g_hook_func(fornet,
                              (void *)proxy_getaddrinfofornet,
                              (void **)&orig_getaddrinfofornet);
        if (g_hook_ret2 != 0) orig_getaddrinfofornet = 0;
        LOGI("hook android_getaddrinfofornet ret=%d", g_hook_ret2);
    } else {
        LOGI("android_getaddrinfofornet 符号未找到，未挂");
    }
    return on_library_loaded;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_vm = vm;
    LOGI("JNI_OnLoad");
    return JNI_VERSION_1_6;
}

/* HookMain 加载库后调用，登记回调对象。 */
JNIEXPORT jstring JNICALL
Java_com_lvmancang_adblock_HookMain_nativeRegister(JNIEnv *env, jobject thiz) {
    static atomic_int probe_started = 0;
    jobject new_ref = (*env)->NewGlobalRef(env, thiz);
    if (!new_ref) return (*env)->NewStringUTF(env, "Native Register 失败: NewGlobalRef");
    /* 旧 global ref 不删：别的线程可能正在 CallBooleanMethod，删了 UAF；每进程登记次数极少，宁漏勿崩 */
    g_self = new_ref;
    jclass cls = (*env)->GetObjectClass(env, thiz);
    g_on_host = (*env)->GetMethodID(env, cls, "onNativeHost",
                                    "(Ljava/lang/String;)Z");
    g_on_diag = (*env)->GetMethodID(env, cls, "onNativeDiag",
                                    "(Ljava/lang/String;)V");
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    LOGI("nativeRegister done, on_host=%p", (void *)g_on_host);
    int expected = 0;
    if (atomic_compare_exchange_strong(&probe_started, &expected, 1)) {
        pthread_t th;
        if (pthread_create(&th, 0, probe_thread, 0) == 0) pthread_detach(th);
    }
    char buf[512];
    snprintf(buf, sizeof(buf),
             "Native Hook 状态: getaddrinfo ret=%d orig=%p, fornet ret=%d, "
             "connect ret=%d orig=%p, sendto ret=%d orig=%p, "
             "send ret=%d orig=%p, gethostbyname ret=%d orig=%p",
             g_hook_ret, (void *)orig_getaddrinfo, g_hook_ret2,
             g_hook_ret_connect, (void *)orig_connect,
             g_hook_ret_sendto, (void *)orig_sendto,
             g_hook_ret_send, (void *)orig_send,
             g_hook_ret_gethostbyname, (void *)orig_gethostbyname);
    return (*env)->NewStringUTF(env, buf);
}
