#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <mach/mach.h>
#include <mach/task_info.h>
#include <sandbox.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_csops
#define SYS_csops 169
#endif

#ifndef SYS_csops_audittoken
#define SYS_csops_audittoken 170
#endif

#ifndef SYS___mac_set_file
#define SYS___mac_set_file 383
#endif

#ifndef SYS___mac_set_link
#define SYS___mac_set_link 385
#endif

#ifndef SYS___mac_set_proc
#define SYS___mac_set_proc 387
#endif

#ifndef SYS___mac_set_fd
#define SYS___mac_set_fd 389
#endif

#define TW_SELF_CS_COUNT 18
#define TW_MAX_WRAP_SIZES 16
#define TW_CS_CDHASH_SIZE 20
#define TW_CSOPS_CDHASH_WITH_INFO_SIZE 21
#define TW_CSOPS_SET_STATUS_FLAGS \
    (0x00000100u | 0x00000200u | 0x00000800u | 0x00001000u)
#define TW_CSOPS_STACK_BUF_SIZE 0x4000u
#define TW_CSOPS_OVERSIZE_BUF_DEFAULT 0x400000u

static int g_count = 128;
static int g_size = 4096;
static int g_rounds = 1;
static int g_hold_ms = 100;
static int g_stagger_us = 0;
static int g_write_mode = 0;
static int g_pipe_mode = 0;
static int g_nocache = 0;
static int g_verbose = 0;
static const char *g_trigger_cmd = NULL;
static const char *g_ready_file = NULL;
static const char *g_root_proof_file = "/tmp/skynecp_aio_cred_shape_root_proof";
static const char *g_root_tag = "aio";

static int write_root_proof(const char *tag);
static void bounded_hold_ms(int hold_ms);

struct tw_cs_snapshot {
    int audit;
    int op;
    uint64_t size;
    long ret;
    int err;
    uint32_t head32;
    uint64_t hash;
};

struct tw_task_snapshot {
    task_flavor_t flavor;
    kern_return_t kr;
    mach_msg_type_number_t count;
    uint64_t head;
    uint64_t hash;
};

struct tw_id_snapshot {
    uid_t uid;
    uid_t euid;
    gid_t gid;
    gid_t egid;
    int ngroups;
    uint64_t group_hash;
};

struct tw_mac_label_user {
    uint64_t len;
    const char *text;
};

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s [-n requests] [-z size] [-r rounds] [-H hold_ms] "
            "[-S submit_stagger_us] [-C trigger_cmd] [-N] [-p] [-w] [-v]\n"
            "  default: requests=128 size=4096 rounds=1 hold_ms=100 "
            "submit_stagger_us=0 fd=file mode=read\n",
            argv0);
}

static long parse_long(const char *s, long lo, long hi, const char *name)
{
    char *end = NULL;
    long v;

    errno = 0;
    v = strtol(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0' || v < lo || v > hi) {
        fprintf(stderr, "bad %s: %s\n", name, s);
        exit(2);
    }
    return v;
}

static int env_flag(const char *name)
{
    const char *value = getenv(name);

    return value && value[0] && strcmp(value, "0") != 0;
}

static size_t env_size(const char *name, size_t defval, size_t minval,
                       size_t maxval)
{
    const char *value = getenv(name);
    char *end = NULL;
    unsigned long long parsed;

    if (!value || !value[0]) {
        return defval;
    }
    errno = 0;
    parsed = strtoull(value, &end, 0);
    if (errno != 0 || !end || *end != '\0') {
        return defval;
    }
    if (parsed < minval) {
        return minval;
    }
    if (parsed > maxval) {
        return maxval;
    }
    return (size_t)parsed;
}

static int tw_env_int(const char *name, int defval, int minval, int maxval)
{
    const char *value = getenv(name);
    char *end = NULL;
    long parsed;

    if (!value || !value[0]) {
        return defval;
    }
    errno = 0;
    parsed = strtol(value, &end, 0);
    if (errno != 0 || !end || *end != '\0') {
        return defval;
    }
    if (parsed < minval) {
        return minval;
    }
    if (parsed > maxval) {
        return maxval;
    }
    return (int)parsed;
}

static uint64_t tw_env_u64(const char *name, uint64_t defval, uint64_t minval,
                           uint64_t maxval)
{
    const char *value = getenv(name);
    char *end = NULL;
    unsigned long long parsed;

    if (!value || !value[0]) {
        return defval;
    }
    errno = 0;
    parsed = strtoull(value, &end, 0);
    if (errno != 0 || !end || *end != '\0') {
        return defval;
    }
    if (parsed < minval) {
        return minval;
    }
    if (parsed > maxval) {
        return maxval;
    }
    return (uint64_t)parsed;
}

static size_t parse_u64_list_env(const char *name, uint64_t *out,
                                 size_t max_out,
                                 const uint64_t *fallback,
                                 size_t fallback_count)
{
    const char *value = getenv(name);
    char *copy;
    char *save = NULL;
    char *part;
    size_t count = 0;
    size_t i;

    if (value && value[0] && max_out > 0) {
        copy = strdup(value);
        if (copy) {
            for (part = strtok_r(copy, ",", &save); part;
                 part = strtok_r(NULL, ",", &save)) {
                char *end = NULL;
                unsigned long long parsed;
                int duplicate = 0;

                errno = 0;
                parsed = strtoull(part, &end, 0);
                if (errno != 0 || end == part || *end != '\0') {
                    continue;
                }
                for (i = 0; i < count; i++) {
                    if (out[i] == (uint64_t)parsed) {
                        duplicate = 1;
                        break;
                    }
                }
                if (!duplicate) {
                    out[count++] = (uint64_t)parsed;
                }
                if (count >= max_out) {
                    break;
                }
            }
            free(copy);
        }
    }
    if (count == 0) {
        count = fallback_count < max_out ? fallback_count : max_out;
        for (i = 0; i < count; i++) {
            out[i] = fallback[i];
        }
    }
    return count;
}

static int should_run_inline_trusted_writer(void)
{
    const char *role = getenv("SKYNECP_AIO_TRIGGER_ROLE");

    if (!env_flag("SKYNECP_AIO_INLINE_TRUSTED_WRITER")) {
        return 0;
    }
    if (!role || !*role || !strcmp(role, "worker") ||
        !strcmp(role, "baseline")) {
        return 1;
    }
    return !strcmp(role, "prefill") &&
           env_flag("SKYNECP_AIO_INLINE_TRUSTED_WRITER_PREFILL");
}

static void log_line(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

static uint64_t tw_hash_bytes(const void *ptr, size_t len)
{
    const uint8_t *p = ptr;
    uint64_t h = 1469598103934665603ULL;
    size_t i;

    for (i = 0; i < len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint32_t tw_load_u32_le(const uint8_t *p)
{
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void tw_fill_buf(uint8_t *buf, size_t len, int op)
{
    memset(buf, 0x40 | (op & 0x1f), len);
    if (len >= 32) {
        memcpy(buf, "SKYNECP-AIO-INLINE-TRUSTED-WRITER", 31);
    }
    if (op == 9 && len >= sizeof(uint32_t)) {
        uint32_t flags = TW_CSOPS_SET_STATUS_FLAGS;
        memcpy(buf, &flags, sizeof(flags));
    }
}

static uint8_t *tw_alloc_csops_buf(uint64_t size, uint8_t *stack_buf,
                                   size_t stack_len, size_t *buf_len,
                                   int *is_mapped)
{
    size_t map_len;
    uint8_t *buf;

    *is_mapped = 0;
    if (size <= stack_len) {
        *buf_len = stack_len;
        return stack_buf;
    }

    map_len = env_size("SKYNECP_TRUSTED_WRITER_CSOPS_BUFFER_BYTES",
                       TW_CSOPS_OVERSIZE_BUF_DEFAULT, 0x10000, 0x4000000);
    buf = mmap(NULL, map_len, PROT_READ | PROT_WRITE,
               MAP_ANON | MAP_PRIVATE, -1, 0);
    if (buf == MAP_FAILED) {
        *buf_len = stack_len;
        return stack_buf;
    }
    *buf_len = map_len;
    *is_mapped = 1;
    return buf;
}

static void tw_free_csops_buf(uint8_t *buf, size_t buf_len, int is_mapped)
{
    if (is_mapped) {
        munmap(buf, buf_len);
    }
}

static FILE *tw_open_log(int *close_out)
{
    const char *outdir = getenv("SKYNECP_AIO_TRIGGER_OUTDIR");
    const char *index = getenv("SKYNECP_AIO_TRIGGER_INDEX");
    char path[1024];
    FILE *fp;

    if (close_out) {
        *close_out = 0;
    }
    if (!outdir || !*outdir || !index || !*index) {
        return stderr;
    }
    snprintf(path, sizeof(path), "%s/trusted_writer.worker.%s.log",
             outdir, index);
    fp = fopen(path, "a");
    if (!fp) {
        return stderr;
    }
    if (close_out) {
        *close_out = 1;
    }
    return fp;
}

static void tw_capture_cs_snapshot(struct tw_cs_snapshot *snapshot,
                                   int audit, int op, uint64_t size,
                                   const audit_token_t *token)
{
    uint8_t stack_buf[TW_CSOPS_STACK_BUF_SIZE];
    uint8_t *buf;
    size_t buf_len;
    long ret;
    int saved_errno;
    int mapped;

    buf = tw_alloc_csops_buf(size, stack_buf, sizeof(stack_buf), &buf_len,
                             &mapped);
    tw_fill_buf(buf, buf_len, op);
    errno = 0;
    if (audit) {
        ret = syscall(SYS_csops_audittoken, getpid(), op, buf, size, token);
    } else {
        ret = syscall(SYS_csops, getpid(), op, buf, size);
    }
    saved_errno = errno;
    snapshot->audit = audit;
    snapshot->op = op;
    snapshot->size = size;
    snapshot->ret = ret;
    snapshot->err = saved_errno;
    snapshot->head32 = tw_load_u32_le(buf);
    snapshot->hash = tw_hash_bytes(buf, buf_len);
    tw_free_csops_buf(buf, buf_len, mapped);
}

static void tw_capture_task_snapshot(struct tw_task_snapshot *snapshot,
                                     task_flavor_t flavor)
{
    uint64_t buf[64];
    mach_msg_type_number_t count =
        (mach_msg_type_number_t)(sizeof(buf) / sizeof(buf[0]));
    kern_return_t kr;

    memset(buf, 0xa5, sizeof(buf));
    kr = task_info(mach_task_self(), flavor, (task_info_t)buf, &count);
    snapshot->flavor = flavor;
    snapshot->kr = kr;
    snapshot->count = count;
    snapshot->head = buf[0];
    snapshot->hash = tw_hash_bytes(buf, sizeof(buf));
}

static void tw_capture_id_snapshot(struct tw_id_snapshot *snapshot)
{
    gid_t groups[64];
    int count;

    memset(groups, 0, sizeof(groups));
    snapshot->uid = getuid();
    snapshot->euid = geteuid();
    snapshot->gid = getgid();
    snapshot->egid = getegid();
    count = getgroups((int)(sizeof(groups) / sizeof(groups[0])), groups);
    if (count < 0) {
        count = 0;
    }
    snapshot->ngroups = count;
    snapshot->group_hash = tw_hash_bytes(groups, sizeof(groups));
}

static void tw_capture_state_set(struct tw_cs_snapshot *cs, size_t cs_count,
                                 struct tw_task_snapshot *tasks,
                                 size_t task_count,
                                 struct tw_id_snapshot *ids,
                                 const audit_token_t *token)
{
    const struct {
        int audit;
        int op;
        uint64_t size;
    } cs_ops[] = {
        {0, 0, 4}, {1, 0, 4},
        {0, 5, TW_CS_CDHASH_SIZE}, {1, 5, TW_CS_CDHASH_SIZE},
        {0, 6, 4}, {1, 6, 4},
        {0, 7, 0x20}, {1, 7, 0x20},
        {0, 10, 0x1000}, {1, 10, 0x1000},
        {0, 11, 0x1000}, {1, 11, 0x1000},
        {0, 16, 0x20}, {1, 16, 0x20},
        {0, 18, TW_CSOPS_CDHASH_WITH_INFO_SIZE},
        {1, 18, TW_CSOPS_CDHASH_WITH_INFO_SIZE},
        {0, 17, 4}, {1, 17, 4},
    };
    const task_flavor_t task_ops[] = {
        TASK_BASIC_INFO_64,
        TASK_EVENTS_INFO,
        TASK_DYLD_INFO,
    };
    size_t i;

    for (i = 0; i < cs_count && i < sizeof(cs_ops) / sizeof(cs_ops[0]); i++) {
        tw_capture_cs_snapshot(&cs[i], cs_ops[i].audit, cs_ops[i].op,
                               cs_ops[i].size, token);
    }
    for (i = 0; i < task_count && i < sizeof(task_ops) / sizeof(task_ops[0]);
         i++) {
        tw_capture_task_snapshot(&tasks[i], task_ops[i]);
    }
    if (ids) {
        tw_capture_id_snapshot(ids);
    }
}

static void tw_print_cs_diff(FILE *fp, const char *stage,
                             const struct tw_cs_snapshot *before,
                             const struct tw_cs_snapshot *after)
{
    int changed = before->ret != after->ret || before->err != after->err ||
                  before->head32 != after->head32 ||
                  before->hash != after->hash;

    fprintf(fp, "trigger state-diff stage=%s kind=csops audit=%d op=%d "
            "size=0x%llx changed=%d before_ret=%ld before_errno=%d "
            "before_head=0x%08x before_hash=0x%016llx after_ret=%ld "
            "after_errno=%d after_head=0x%08x after_hash=0x%016llx "
            "uid=%d euid=%d\n",
            stage, before->audit, before->op, (unsigned long long)before->size,
            changed, before->ret, before->err, before->head32,
            (unsigned long long)before->hash, after->ret, after->err,
            after->head32, (unsigned long long)after->hash,
            getuid(), geteuid());
}

static void tw_print_task_diff(FILE *fp, const char *stage,
                               const struct tw_task_snapshot *before,
                               const struct tw_task_snapshot *after)
{
    int changed = before->kr != after->kr || before->count != after->count ||
                  before->head != after->head || before->hash != after->hash;

    fprintf(fp, "trigger state-diff stage=%s kind=task_info flavor=%d "
            "changed=%d before_kr=0x%x before_count=%u "
            "before_head=0x%016llx before_hash=0x%016llx after_kr=0x%x "
            "after_count=%u after_head=0x%016llx after_hash=0x%016llx "
            "uid=%d euid=%d\n",
            stage, before->flavor, changed, before->kr, before->count,
            (unsigned long long)before->head,
            (unsigned long long)before->hash, after->kr, after->count,
            (unsigned long long)after->head, (unsigned long long)after->hash,
            getuid(), geteuid());
}

static void tw_print_id_diff(FILE *fp, const char *stage,
                             const struct tw_id_snapshot *before,
                             const struct tw_id_snapshot *after)
{
    int changed = before->uid != after->uid || before->euid != after->euid ||
                  before->gid != after->gid || before->egid != after->egid ||
                  before->ngroups != after->ngroups ||
                  before->group_hash != after->group_hash;

    fprintf(fp, "trigger state-diff stage=%s kind=ids changed=%d "
            "before_uid=%d before_euid=%d before_gid=%d before_egid=%d "
            "before_ngroups=%d before_group_hash=0x%016llx after_uid=%d "
            "after_euid=%d after_gid=%d after_egid=%d after_ngroups=%d "
            "after_group_hash=0x%016llx uid=%d euid=%d\n",
            stage, changed, before->uid, before->euid, before->gid,
            before->egid, before->ngroups,
            (unsigned long long)before->group_hash, after->uid, after->euid,
            after->gid, after->egid, after->ngroups,
            (unsigned long long)after->group_hash, getuid(), geteuid());
}

static void tw_print_state_diffs(FILE *fp, const char *stage,
                                 const struct tw_cs_snapshot *before_cs,
                                 const struct tw_cs_snapshot *after_cs,
                                 size_t cs_count,
                                 const struct tw_task_snapshot *before_tasks,
                                 const struct tw_task_snapshot *after_tasks,
                                 size_t task_count,
                                 const struct tw_id_snapshot *before_ids,
                                 const struct tw_id_snapshot *after_ids)
{
    size_t i;

    for (i = 0; i < cs_count; i++) {
        tw_print_cs_diff(fp, stage, &before_cs[i], &after_cs[i]);
    }
    for (i = 0; i < task_count; i++) {
        tw_print_task_diff(fp, stage, &before_tasks[i], &after_tasks[i]);
    }
    if (before_ids && after_ids) {
        tw_print_id_diff(fp, stage, before_ids, after_ids);
    }
}

static void tw_run_csops_one(FILE *fp, int audit, int op, uint64_t size,
                             const audit_token_t *token)
{
    uint8_t stack_buf[TW_CSOPS_STACK_BUF_SIZE];
    uint8_t *buf;
    size_t buf_len;
    long ret;
    int saved_errno;
    int mapped;

    buf = tw_alloc_csops_buf(size, stack_buf, sizeof(stack_buf), &buf_len,
                             &mapped);
    tw_fill_buf(buf, buf_len, op);
    errno = 0;
    if (audit) {
        ret = syscall(SYS_csops_audittoken, getpid(), op, buf, size, token);
    } else {
        ret = syscall(SYS_csops, getpid(), op, buf, size);
    }
    saved_errno = errno;
    fprintf(fp, "trigger csops scope=self target=%d audit=%d op=%d "
            "size=0x%llx ret=%ld errno=%d(%s) uid=%d euid=%d "
            "head=%02x%02x%02x%02x\n",
            getpid(), audit, op, (unsigned long long)size, ret, saved_errno,
            strerror(saved_errno), getuid(), geteuid(),
            buf[0], buf[1], buf[2], buf[3]);
    tw_free_csops_buf(buf, buf_len, mapped);
}

static void tw_run_mac_set_one(FILE *fp, const char *kind, uint64_t size)
{
    char path[] = "/tmp/skynecp_tw_mac.XXXXXX";
    const char *text = "sandbox";
    struct tw_mac_label_user label;
    long ret = -1;
    int saved_errno;
    int fd = -1;

    label.len = size;
    label.text = text;
    if (!strcmp(kind, "fd") || !strcmp(kind, "file") ||
        !strcmp(kind, "link")) {
        fd = mkstemp(path);
    }

    errno = 0;
    if (!strcmp(kind, "proc")) {
        ret = syscall(SYS___mac_set_proc, &label);
    } else if (!strcmp(kind, "fd")) {
        ret = fd >= 0 ? syscall(SYS___mac_set_fd, fd, &label) : -1;
    } else if (!strcmp(kind, "file")) {
        ret = syscall(SYS___mac_set_file, path, &label);
    } else if (!strcmp(kind, "link")) {
        ret = syscall(SYS___mac_set_link, path, &label);
    } else {
        errno = EINVAL;
    }
    saved_errno = errno;
    fprintf(fp, "trigger mac_set kind=%s size=0x%llx ret=%ld errno=%d(%s) "
            "uid=%d euid=%d inline=1\n",
            kind, (unsigned long long)size, ret, saved_errno,
            strerror(saved_errno), getuid(), geteuid());

    if (fd >= 0) {
        close(fd);
    }
    if (!strcmp(kind, "file") || !strcmp(kind, "link")) {
        unlink(path);
    }
}

static void tw_run_task_info_one(FILE *fp, task_flavor_t flavor)
{
    uint64_t buf[64];
    mach_msg_type_number_t count =
        (mach_msg_type_number_t)(sizeof(buf) / sizeof(buf[0]));
    kern_return_t kr;

    memset(buf, 0xa5, sizeof(buf));
    kr = task_info(mach_task_self(), flavor, (task_info_t)buf, &count);
    fprintf(fp, "trigger task_info flavor=%d kr=0x%x count=%u uid=%d "
            "euid=%d head=%016llx\n",
            flavor, kr, count, getuid(), geteuid(),
            (unsigned long long)buf[0]);
}

static const char *tw_sandbox_profile_for_name(const char *name)
{
    if (!name || !name[0] || strcmp(name, "no-internet") == 0) {
        return kSBXProfileNoInternet;
    }
    if (strcmp(name, "no-network") == 0) {
        return kSBXProfileNoNetwork;
    }
    if (strcmp(name, "no-write") == 0) {
        return kSBXProfileNoWrite;
    }
    if (strcmp(name, "no-write-except-temporary") == 0) {
        return kSBXProfileNoWriteExceptTemporary;
    }
    if (strcmp(name, "pure-computation") == 0) {
        return kSBXProfilePureComputation;
    }
    return name;
}

static int tw_sandbox_apply_once(FILE *fp, const char *profile_name,
                                 uint64_t flags, int index,
                                 const char *mode)
{
    const char *profile = tw_sandbox_profile_for_name(profile_name);
    char *errorbuf = NULL;
    int ret;
    int saved_errno;

    errno = 0;
    ret = sandbox_init(profile, flags, &errorbuf);
    saved_errno = errno;
    fprintf(fp, "trigger sandbox-pulse apply index=%d mode=%s profile=%s "
            "resolved=%s flags=0x%llx ret=%d errno=%d(%s) error=%s "
            "uid=%d euid=%d inline=1\n",
            index, mode, profile_name && profile_name[0] ? profile_name : "",
            profile, (unsigned long long)flags, ret, saved_errno,
            strerror(saved_errno), errorbuf ? errorbuf : "", getuid(),
            geteuid());
    if (errorbuf) {
        sandbox_free_error(errorbuf);
    }
    return ret;
}

static void tw_sandbox_hold_if_requested(FILE *fp, int index,
                                         const char *mode, int hold_ms)
{
    if (hold_ms <= 0) {
        return;
    }
    fprintf(fp, "trigger sandbox-pulse hold index=%d mode=%s hold_ms=%d "
            "uid=%d euid=%d inline=1\n",
            index, mode, hold_ms, getuid(), geteuid());
    fflush(fp);
    usleep((useconds_t)hold_ms * 1000);
}

static pid_t tw_launch_sandbox_pulse_child(FILE *fp, const char *profile_name,
                                           uint64_t flags, int index,
                                           int hold_ms, int async)
{
    pid_t pid;

    fprintf(fp, "trigger sandbox-pulse start index=%d profile=%s flags=0x%llx "
            "fork=1 async=%d hold_ms=%d uid=%d euid=%d inline=1\n",
            index, profile_name && profile_name[0] ? profile_name : "",
            (unsigned long long)flags, async, hold_ms, getuid(), geteuid());
    fflush(fp);

    pid = fork();
    if (pid < 0) {
        fprintf(fp, "trigger sandbox-pulse fork-failed index=%d "
                "errno=%d(%s) uid=%d euid=%d inline=1\n",
                index, errno, strerror(errno), getuid(), geteuid());
        return -1;
    }
    if (pid == 0) {
        audit_token_t token;
        mach_msg_type_number_t token_count = TASK_AUDIT_TOKEN_COUNT;
        struct tw_cs_snapshot before_cs[TW_SELF_CS_COUNT];
        struct tw_cs_snapshot after_cs[TW_SELF_CS_COUNT];
        struct tw_task_snapshot before_tasks[3];
        struct tw_task_snapshot after_tasks[3];
        struct tw_id_snapshot before_ids;
        struct tw_id_snapshot after_ids;
        int use_diff = env_flag("SKYNECP_TRUSTED_WRITER_TRIGGER_DIFF");
        int ret;

        memset(&token, 0, sizeof(token));
        if (use_diff) {
            kern_return_t kr;

            kr = task_info(mach_task_self(), TASK_AUDIT_TOKEN,
                           (task_info_t)&token, &token_count);
            fprintf(fp, "trigger sandbox-pulse child-diff-start index=%d "
                    "pid=%d audit_kr=0x%x audit_count=%u uid=%d euid=%d "
                    "inline=1\n",
                    index, getpid(), kr, token_count, getuid(), geteuid());
            tw_capture_state_set(before_cs,
                                 sizeof(before_cs) / sizeof(before_cs[0]),
                                 before_tasks,
                                 sizeof(before_tasks) / sizeof(before_tasks[0]),
                                 &before_ids, &token);
        }
        ret = tw_sandbox_apply_once(fp, profile_name, flags, index, "child");
        if (use_diff) {
            tw_capture_state_set(after_cs,
                                 sizeof(after_cs) / sizeof(after_cs[0]),
                                 after_tasks,
                                 sizeof(after_tasks) / sizeof(after_tasks[0]),
                                 &after_ids, &token);
            tw_print_state_diffs(fp, "sandbox-pulse-child", before_cs,
                                 after_cs,
                                 sizeof(before_cs) / sizeof(before_cs[0]),
                                 before_tasks, after_tasks,
                                 sizeof(before_tasks) / sizeof(before_tasks[0]),
                                 &before_ids, &after_ids);
        }
        if (ret == 0) {
            tw_sandbox_hold_if_requested(fp, index, "child", hold_ms);
        }
        fflush(fp);
        _exit(ret == 0 ? 0 : 1);
    }
    return pid;
}

static void tw_wait_sandbox_pulse_child(FILE *fp, pid_t pid, int index)
{
    int status = 0;

    if (waitpid(pid, &status, 0) < 0) {
        fprintf(fp, "trigger sandbox-pulse wait-failed index=%d child=%d "
                "errno=%d(%s) uid=%d euid=%d inline=1\n",
                index, pid, errno, strerror(errno), getuid(), geteuid());
        return;
    }
    fprintf(fp, "trigger sandbox-pulse done index=%d child=%d status=0x%x "
            "uid=%d euid=%d inline=1\n",
            index, pid, status, getuid(), geteuid());
}

static void tw_run_sandbox_pulse(FILE *fp, const char *profile_name,
                                 uint64_t flags, int fork_child, int index,
                                 int hold_ms)
{
    pid_t pid;

    if (!fork_child) {
        int ret;

        fprintf(fp, "trigger sandbox-pulse start index=%d profile=%s "
                "flags=0x%llx fork=0 async=0 hold_ms=%d uid=%d euid=%d "
                "inline=1\n",
                index, profile_name && profile_name[0] ? profile_name : "",
                (unsigned long long)flags, hold_ms, getuid(), geteuid());
        ret = tw_sandbox_apply_once(fp, profile_name, flags, index, "self");
        if (ret == 0) {
            tw_sandbox_hold_if_requested(fp, index, "self", hold_ms);
        }
        return;
    }

    pid = tw_launch_sandbox_pulse_child(fp, profile_name, flags, index,
                                        hold_ms, 0);
    if (pid > 0) {
        tw_wait_sandbox_pulse_child(fp, pid, index);
    }
}

static void tw_run_sandbox_pulses(FILE *fp, const char *profile_name,
                                  uint64_t flags, int fork_child, int count,
                                  int sleep_us, int hold_ms, int async)
{
    pid_t pids[128];
    int indexes[128];
    int launched = 0;
    int i;

    if (async && fork_child) {
        for (i = 0; i < count; i++) {
            pid_t pid = tw_launch_sandbox_pulse_child(fp, profile_name, flags,
                                                      i, hold_ms, 1);
            if (pid > 0 && launched < (int)(sizeof(pids) / sizeof(pids[0]))) {
                pids[launched] = pid;
                indexes[launched] = i;
                launched++;
            }
            if (sleep_us > 0 && i + 1 < count) {
                usleep((useconds_t)sleep_us);
            }
        }
        for (i = 0; i < launched; i++) {
            tw_wait_sandbox_pulse_child(fp, pids[i], indexes[i]);
        }
        return;
    }

    for (i = 0; i < count; i++) {
        tw_run_sandbox_pulse(fp, profile_name, flags, fork_child, i, hold_ms);
        if (sleep_us > 0 && i + 1 < count) {
            usleep((useconds_t)sleep_us);
        }
    }
}

static int run_inline_exec_writer(int round, int pending, const char *stage)
{
    const char *cmd_env = getenv("SKYNECP_AIO_INLINE_TRUSTED_WRITER_EXEC_CMD");
    const char *outdir = getenv("SKYNECP_AIO_TRIGGER_OUTDIR");
    const char *index = getenv("SKYNECP_AIO_TRIGGER_INDEX");
    char cmd[2048];
    char round_buf[32];
    char pending_buf[32];
    int rc;

    if ((!cmd_env || !*cmd_env) &&
        !env_flag("SKYNECP_AIO_INLINE_TRUSTED_WRITER_EXEC_EXTERNAL")) {
        return 0;
    }

    snprintf(round_buf, sizeof(round_buf), "%d", round);
    snprintf(pending_buf, sizeof(pending_buf), "%d", pending);
    setenv("SKYNECP_AIO_SHAPE_ROUND", round_buf, 1);
    setenv("SKYNECP_AIO_SHAPE_PENDING", pending_buf, 1);
    setenv("SKYNECP_AIO_INLINE_STAGE", stage ?: "submit", 1);

    if (cmd_env && *cmd_env) {
        rc = system(cmd_env);
    } else {
        snprintf(cmd, sizeof(cmd),
                 "./packet_state_observer >> "
                 "\"%s/trusted_writer.worker.%s.log\" 2>&1",
                 (outdir && *outdir) ? outdir : ".",
                 (index && *index) ? index : "0");
        rc = system(cmd);
    }
    if (g_verbose) {
        log_line("[aio-shape] inline-exec stage=%s round=%d pending=%d "
                 "rc=%d\n",
                 stage ?: "submit", round, pending, rc);
    }
    return rc;
}

static void run_inline_trusted_writer(int round, int pending, const char *stage)
{
    audit_token_t token;
    mach_msg_type_number_t token_count = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t kr;
    const int read_ops[] = {0, 5, 6, 7, 10, 11, 14, 16, 17, 18};
    const struct {
        int op;
        uint64_t size;
    } exact_read_ops[] = {
        {5, TW_CS_CDHASH_SIZE},
        {18, TW_CSOPS_CDHASH_WITH_INFO_SIZE},
    };
    const int mutate_ops[] = {2, 3, 8, 9, 12, 13, 15};
    const uint64_t normal_sizes[] = {4, 0x20, 0x1000};
    const uint64_t default_wrap_sizes[] = {
        0xfffffffffffffe00ULL,
        0xfffffffffffffff0ULL,
    };
    uint64_t wrap_sizes[TW_MAX_WRAP_SIZES];
    struct tw_cs_snapshot before_cs[TW_SELF_CS_COUNT];
    struct tw_cs_snapshot after_cs[TW_SELF_CS_COUNT];
    struct tw_cs_snapshot step_cs[TW_SELF_CS_COUNT];
    struct tw_task_snapshot before_tasks[3];
    struct tw_task_snapshot after_tasks[3];
    struct tw_task_snapshot step_tasks[3];
    struct tw_id_snapshot before_ids;
    struct tw_id_snapshot after_ids;
    struct tw_id_snapshot step_ids;
    char round_buf[32];
    char pending_buf[32];
    int close_log = 0;
    FILE *fp;
    int use_wrap = env_flag("SKYNECP_TRUSTED_WRITER_TRIGGER_WRAP");
    int use_mutating = env_flag("SKYNECP_TRUSTED_WRITER_TRIGGER_MUTATE");
    int use_mutating_wrap =
        env_flag("SKYNECP_TRUSTED_WRITER_TRIGGER_MUTATE_WRAP");
    int use_mac = env_flag("SKYNECP_TRUSTED_WRITER_TRIGGER_MAC");
    int use_diff = env_flag("SKYNECP_TRUSTED_WRITER_TRIGGER_DIFF");
    int sandbox_pulse_requested =
        env_flag("SKYNECP_TRUSTED_WRITER_SANDBOX_PULSE");
    int sandbox_pulse_count =
        tw_env_int("SKYNECP_TRUSTED_WRITER_SANDBOX_PULSE_COUNT",
                   sandbox_pulse_requested ? 1 : 0, 0, 128);
    int sandbox_pulse_sleep_us =
        tw_env_int("SKYNECP_TRUSTED_WRITER_SANDBOX_PULSE_SLEEP_US", 0, 0,
                   10000000);
    const char *sandbox_pulse_profile =
        getenv("SKYNECP_TRUSTED_WRITER_SANDBOX_PROFILE");
    uint64_t sandbox_pulse_flags =
        tw_env_u64("SKYNECP_TRUSTED_WRITER_SANDBOX_FLAGS", SANDBOX_NAMED, 0,
                   UINT64_MAX);
    int sandbox_pulse_fork =
        tw_env_int("SKYNECP_TRUSTED_WRITER_SANDBOX_FORK",
                   sandbox_pulse_requested ? 1 : 0, 0, 1);
    int sandbox_pulse_hold_ms =
        tw_env_int("SKYNECP_TRUSTED_WRITER_SANDBOX_HOLD_MS", 0, 0, 600000);
    int sandbox_pulse_async =
        tw_env_int("SKYNECP_TRUSTED_WRITER_SANDBOX_ASYNC", 0, 0, 1);
    size_t wrap_count =
        parse_u64_list_env("SKYNECP_TRUSTED_WRITER_WRAP_SIZES", wrap_sizes,
                           sizeof(wrap_sizes) / sizeof(wrap_sizes[0]),
                           default_wrap_sizes,
                           sizeof(default_wrap_sizes) /
                               sizeof(default_wrap_sizes[0]));
    size_t i;
    size_t j;

    if (!sandbox_pulse_profile || !sandbox_pulse_profile[0]) {
        sandbox_pulse_profile = "no-internet";
    }
    if (sandbox_pulse_requested && sandbox_pulse_count == 0) {
        sandbox_pulse_count = 1;
    }

    snprintf(round_buf, sizeof(round_buf), "%d", round);
    snprintf(pending_buf, sizeof(pending_buf), "%d", pending);
    setenv("SKYNECP_AIO_SHAPE_ROUND", round_buf, 1);
    setenv("SKYNECP_AIO_SHAPE_PENDING", pending_buf, 1);

    if (run_inline_exec_writer(round, pending, stage) != 0 ||
        env_flag("SKYNECP_AIO_INLINE_TRUSTED_WRITER_EXEC_ONLY")) {
        return;
    }

    fp = tw_open_log(&close_log);
    memset(&token, 0, sizeof(token));
    kr = task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token,
                   &token_count);
    fprintf(fp, "trigger start pid=%d ppid=%d uid=%d euid=%d role=%s "
            "index=%s round=%d pending=%d audit_kr=0x%x audit_count=%u "
            "mutate=%d wrap=%d mutate_wrap=%d mac=%d diff=%d "
            "target_children=0 target_self_mutate=0 inline=1 "
            "inline_stage=%s wrap_count=%zu wrap_env=%s "
            "sandbox_pulse_count=%d sandbox_profile=%s sandbox_flags=0x%llx "
            "sandbox_fork=%d sandbox_sleep_us=%d sandbox_hold_ms=%d "
            "sandbox_async=%d\n",
            getpid(), getppid(), getuid(), geteuid(),
            getenv("SKYNECP_AIO_TRIGGER_ROLE") ?: "",
            getenv("SKYNECP_AIO_TRIGGER_INDEX") ?: "",
            round, pending, kr, token_count, use_mutating, use_wrap,
            use_mutating_wrap, use_mac, use_diff, stage ?: "submit", wrap_count,
            getenv("SKYNECP_TRUSTED_WRITER_WRAP_SIZES") ?: "",
            sandbox_pulse_count, sandbox_pulse_profile,
            (unsigned long long)sandbox_pulse_flags, sandbox_pulse_fork,
            sandbox_pulse_sleep_us, sandbox_pulse_hold_ms,
            sandbox_pulse_async);

    for (i = 0; i < sizeof(read_ops) / sizeof(read_ops[0]); i++) {
        for (j = 0; j < sizeof(normal_sizes) / sizeof(normal_sizes[0]); j++) {
            tw_run_csops_one(fp, 0, read_ops[i], normal_sizes[j], &token);
            tw_run_csops_one(fp, 1, read_ops[i], normal_sizes[j], &token);
        }
    }
    for (i = 0; i < sizeof(exact_read_ops) / sizeof(exact_read_ops[0]); i++) {
        tw_run_csops_one(fp, 0, exact_read_ops[i].op,
                         exact_read_ops[i].size, &token);
        tw_run_csops_one(fp, 1, exact_read_ops[i].op,
                         exact_read_ops[i].size, &token);
    }
    if (use_wrap) {
        for (i = 0; i < sizeof(read_ops) / sizeof(read_ops[0]); i++) {
            for (j = 0; j < wrap_count; j++) {
                tw_run_csops_one(fp, 0, read_ops[i], wrap_sizes[j], &token);
                tw_run_csops_one(fp, 1, read_ops[i], wrap_sizes[j], &token);
            }
        }
    }

    if (use_mac) {
        const char *mac_kinds[] = {"proc", "fd", "file", "link"};
        for (i = 0; i < sizeof(mac_kinds) / sizeof(mac_kinds[0]); i++) {
            tw_run_mac_set_one(fp, mac_kinds[i], 4);
            if (use_wrap) {
                for (j = 0; j < wrap_count; j++) {
                    tw_run_mac_set_one(fp, mac_kinds[i], wrap_sizes[j]);
                }
            }
        }
    }

    if (use_mutating) {
        if (use_diff) {
            tw_capture_state_set(before_cs,
                                 sizeof(before_cs) / sizeof(before_cs[0]),
                                 before_tasks,
                                 sizeof(before_tasks) / sizeof(before_tasks[0]),
                                 &before_ids, &token);
        }
        for (i = 0; i < sizeof(mutate_ops) / sizeof(mutate_ops[0]); i++) {
            tw_run_csops_one(fp, 0, mutate_ops[i], 4, &token);
            tw_run_csops_one(fp, 1, mutate_ops[i], 4, &token);
            if (use_diff) {
                tw_capture_state_set(step_cs,
                                     sizeof(step_cs) / sizeof(step_cs[0]),
                                     step_tasks,
                                     sizeof(step_tasks) / sizeof(step_tasks[0]),
                                     &step_ids, &token);
                fprintf(fp, "trigger state-step op=%d uid=%d euid=%d\n",
                        mutate_ops[i], getuid(), geteuid());
                tw_print_state_diffs(fp, "step", before_cs, step_cs,
                                     sizeof(before_cs) / sizeof(before_cs[0]),
                                     before_tasks, step_tasks,
                                     sizeof(before_tasks) / sizeof(before_tasks[0]),
                                     &before_ids, &step_ids);
            }
        }
        if (use_mutating_wrap) {
            for (i = 0; i < sizeof(mutate_ops) / sizeof(mutate_ops[0]); i++) {
                for (j = 0; j < wrap_count; j++) {
                    tw_run_csops_one(fp, 0, mutate_ops[i], wrap_sizes[j],
                                     &token);
                    tw_run_csops_one(fp, 1, mutate_ops[i], wrap_sizes[j],
                                     &token);
                    if (use_diff) {
                        tw_capture_state_set(
                            step_cs, sizeof(step_cs) / sizeof(step_cs[0]),
                            step_tasks,
                            sizeof(step_tasks) / sizeof(step_tasks[0]),
                            &step_ids, &token);
                        fprintf(fp, "trigger state-step-wrap op=%d "
                                "size=0x%llx uid=%d euid=%d\n",
                                mutate_ops[i],
                                (unsigned long long)wrap_sizes[j],
                                getuid(), geteuid());
                        tw_print_state_diffs(
                            fp, "wrap", before_cs, step_cs,
                            sizeof(before_cs) / sizeof(before_cs[0]),
                            before_tasks, step_tasks,
                            sizeof(before_tasks) / sizeof(before_tasks[0]),
                            &before_ids, &step_ids);
                    }
                }
            }
        }
        if (use_diff) {
            tw_capture_state_set(after_cs,
                                 sizeof(after_cs) / sizeof(after_cs[0]),
                                 after_tasks,
                                 sizeof(after_tasks) / sizeof(after_tasks[0]),
                                 &after_ids, &token);
            tw_print_state_diffs(fp, "final", before_cs, after_cs,
                                 sizeof(before_cs) / sizeof(before_cs[0]),
                                 before_tasks, after_tasks,
                                 sizeof(before_tasks) / sizeof(before_tasks[0]),
                                 &before_ids, &after_ids);
        }
    }

    if (sandbox_pulse_count > 0) {
        if (use_diff) {
            tw_capture_state_set(before_cs,
                                 sizeof(before_cs) / sizeof(before_cs[0]),
                                 before_tasks,
                                 sizeof(before_tasks) / sizeof(before_tasks[0]),
                                 &before_ids, &token);
        }
        tw_run_sandbox_pulses(fp, sandbox_pulse_profile, sandbox_pulse_flags,
                              sandbox_pulse_fork, sandbox_pulse_count,
                              sandbox_pulse_sleep_us, sandbox_pulse_hold_ms,
                              sandbox_pulse_async);
        if (use_diff) {
            tw_capture_state_set(after_cs,
                                 sizeof(after_cs) / sizeof(after_cs[0]),
                                 after_tasks,
                                 sizeof(after_tasks) / sizeof(after_tasks[0]),
                                 &after_ids, &token);
            tw_print_state_diffs(fp, "sandbox-pulse", before_cs, after_cs,
                                 sizeof(before_cs) / sizeof(before_cs[0]),
                                 before_tasks, after_tasks,
                                 sizeof(before_tasks) / sizeof(before_tasks[0]),
                                 &before_ids, &after_ids);
        }
    }

    tw_run_task_info_one(fp, TASK_BASIC_INFO_64);
    tw_run_task_info_one(fp, TASK_EVENTS_INFO);
    tw_run_task_info_one(fp, TASK_DYLD_INFO);
    fprintf(fp, "trigger done pid=%d uid=%d euid=%d inline=1 "
            "inline_stage=%s\n",
            getpid(), getuid(), geteuid(), stage ?: "submit");
    fflush(fp);
    if (close_log) {
        fclose(fp);
    }
}

static int parse_inline_hold_points(int *points, int max_points, int hold_ms)
{
    const char *value = getenv("SKYNECP_AIO_INLINE_TRUSTED_WRITER_HOLD_MS");
    char *copy;
    char *save = NULL;
    char *part;
    int count = 0;
    int i;

    if (!value || !*value || max_points <= 0) {
        return 0;
    }
    copy = strdup(value);
    if (!copy) {
        return 0;
    }
    for (part = strtok_r(copy, ",", &save); part;
         part = strtok_r(NULL, ",", &save)) {
        char *end = NULL;
        long parsed;
        int pos;

        errno = 0;
        parsed = strtol(part, &end, 0);
        if (errno != 0 || end == part || *end != '\0' ||
            parsed < 0 || parsed > hold_ms) {
            continue;
        }
        if (count >= max_points) {
            break;
        }
        pos = count;
        while (pos > 0 && points[pos - 1] > (int)parsed) {
            points[pos] = points[pos - 1];
            pos--;
        }
        points[pos] = (int)parsed;
        count++;
    }
    free(copy);
    for (i = 1; i < count;) {
        if (points[i] == points[i - 1]) {
            memmove(&points[i], &points[i + 1],
                    (size_t)(count - i - 1) * sizeof(points[0]));
            count--;
        } else {
            i++;
        }
    }
    return count;
}

static int inline_signal_poll_ms(void)
{
    const char *value = getenv("SKYNECP_AIO_INLINE_TRUSTED_WRITER_SIGNAL_POLL_MS");
    long parsed;
    char *end = NULL;

    if (!value || !*value) {
        return 25;
    }
    errno = 0;
    parsed = strtol(value, &end, 0);
    if (errno != 0 || end == value || *end != '\0' ||
        parsed <= 0 || parsed > 1000) {
        return 25;
    }
    return (int)parsed;
}

static int inline_signal_ready(const char *path)
{
    struct stat st;

    return path && *path && stat(path, &st) == 0 && st.st_size > 0;
}

static void hold_with_inline_trusted_writer(int hold_ms, int round, int pending)
{
    const char *signal_file = getenv("SKYNECP_AIO_INLINE_TRUSTED_WRITER_SIGNAL_FILE");
    int points[16];
    int point_count;
    int point_index = 0;
    int signal_fired = 0;
    int elapsed = 0;
    int poll_ms = inline_signal_poll_ms();

    if (!should_run_inline_trusted_writer()) {
        bounded_hold_ms(hold_ms);
        return;
    }

    if (signal_file && *signal_file &&
        env_flag("SKYNECP_AIO_INLINE_TRUSTED_WRITER_SIGNAL_UNLINK")) {
        (void)unlink(signal_file);
    }
    point_count = parse_inline_hold_points(
        points, (int)(sizeof(points) / sizeof(points[0])), hold_ms);
    if (point_count <= 0 && (!signal_file || !*signal_file)) {
        bounded_hold_ms(hold_ms);
        return;
    }

    if (inline_signal_ready(signal_file)) {
        run_inline_trusted_writer(round, pending, "signal");
        signal_fired = 1;
    }
    while (point_index < point_count && points[point_index] <= elapsed) {
        char stage[32];
        snprintf(stage, sizeof(stage), "hold%dms", points[point_index]);
        run_inline_trusted_writer(round, pending, stage);
        point_index++;
    }
    while (elapsed < hold_ms) {
        int next_point = point_index < point_count ? points[point_index] : hold_ms;
        int remaining = hold_ms - elapsed;
        int chunk = remaining > 100 ? 100 : remaining;

        if (next_point > elapsed && next_point - elapsed < chunk) {
            chunk = next_point - elapsed;
        }
        if (!signal_fired && signal_file && *signal_file && poll_ms < chunk) {
            chunk = poll_ms;
        }
        if (chunk > 0) {
            if (write_root_proof("hold")) {
                return;
            }
            usleep((useconds_t)chunk * 1000);
            elapsed += chunk;
        }
        if (!signal_fired && inline_signal_ready(signal_file)) {
            run_inline_trusted_writer(round, pending, "signal");
            signal_fired = 1;
        }
        while (point_index < point_count && points[point_index] <= elapsed) {
            char stage[32];
            snprintf(stage, sizeof(stage), "hold%dms", points[point_index]);
            run_inline_trusted_writer(round, pending, stage);
            point_index++;
        }
    }
}

static int write_root_proof(const char *tag)
{
    int fd;
    const char *path = g_root_proof_file;
    const char *prefix = g_root_tag;

    if (geteuid() != 0 && getuid() != 0) {
        return 0;
    }

    if (!path || !*path) {
        path = "/tmp/skynecp_aio_cred_shape_root_proof";
    }
    if (!prefix || !*prefix) {
        prefix = "aio";
    }
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) {
        return 1;
    }
    dprintf(fd, "role=%s tag=%s pid=%d uid=%d euid=%d gid=%d egid=%d\n",
            prefix, tag, getpid(), getuid(), geteuid(), getgid(), getegid());
    close(fd);
    return 1;
}

static void bounded_hold_ms(int hold_ms)
{
    int remaining = hold_ms;

    while (remaining > 0) {
        int chunk = remaining > 100 ? 100 : remaining;
        if (write_root_proof("hold")) {
            return;
        }
        usleep((useconds_t)chunk * 1000);
        remaining -= chunk;
    }
}

static int prepare_file(int *fd_out, char *path, size_t path_len)
{
    int fd;
    char tmpl[] = "/tmp/skynecp_aio_shape.XXXXXX";
    char *buf;
    int total;
    int wrote = 0;

    fd = mkstemp(tmpl);
    if (fd < 0) {
        perror("mkstemp");
        return -1;
    }
    strlcpy(path, tmpl, path_len);

    total = g_count * g_size;
    if (total < g_size) {
        total = g_size;
    }
    buf = calloc(1, (size_t)g_size);
    if (!buf) {
        perror("calloc file buffer");
        close(fd);
        return -1;
    }
    memset(buf, g_write_mode ? 0x57 : 0x52, (size_t)g_size);
    while (wrote < total) {
        ssize_t rc = write(fd, buf, (size_t)g_size);
        if (rc <= 0) {
            perror("write temp");
            free(buf);
            close(fd);
            return -1;
        }
        wrote += (int)rc;
    }
    free(buf);
    if (fsync(fd) != 0 && g_verbose) {
        perror("fsync");
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
        perror("lseek");
        close(fd);
        return -1;
    }
#ifdef F_NOCACHE
    if (g_nocache && fcntl(fd, F_NOCACHE, 1) != 0 && g_verbose) {
        perror("fcntl F_NOCACHE");
    }
#endif
    *fd_out = fd;
    return 0;
}

static int prepare_pipe(int *fd_out, int *write_fd_out, char *path,
                        size_t path_len)
{
    int fds[2];

    if (pipe(fds) != 0) {
        perror("pipe");
        return -1;
    }
    snprintf(path, path_len, "pipe:r=%d,w=%d", fds[0], fds[1]);
    *fd_out = g_write_mode ? fds[1] : fds[0];
    *write_fd_out = g_write_mode ? fds[0] : fds[1];
    return 0;
}

static void complete_pipe_requests(int write_fd)
{
    char *buf;
    int i;

    if (write_fd < 0 || g_write_mode) {
        return;
    }

    buf = calloc(1, (size_t)g_size);
    if (!buf) {
        perror("calloc pipe completer");
        return;
    }
    memset(buf, 0x50, (size_t)g_size);
    for (i = 0; i < g_count; i++) {
        ssize_t rc = write(write_fd, buf, (size_t)g_size);
        if (rc < 0) {
            if (g_verbose) {
                fprintf(stderr, "[aio-shape] pipe complete idx=%d errno=%d(%s)\n",
                        i, errno, strerror(errno));
            }
            break;
        }
    }
    free(buf);
}

static int submit_batch(int fd, struct aiocb *cbs, struct aiocb **list,
                        char *bufs)
{
    int submitted = 0;
    int i;

    memset(cbs, 0, sizeof(*cbs) * (size_t)g_count);
    for (i = 0; i < g_count; i++) {
        struct aiocb *cb = &cbs[i];
        cb->aio_fildes = fd;
        cb->aio_buf = bufs + (size_t)i * (size_t)g_size;
        cb->aio_nbytes = (size_t)g_size;
        cb->aio_offset = g_pipe_mode ? 0 : (off_t)i * (off_t)g_size;
        cb->aio_lio_opcode = g_write_mode ? LIO_WRITE : LIO_READ;
        cb->aio_sigevent.sigev_notify = SIGEV_NONE;
        list[i] = cb;
        if (g_write_mode) {
            memset((void *)cb->aio_buf, 0xa0 + (i & 0x1f), (size_t)g_size);
        }
    }

    if (lio_listio(LIO_NOWAIT, list, g_count, NULL) == 0) {
        return g_count;
    }

    if (g_verbose) {
        fprintf(stderr, "[aio-shape] lio_listio batch failed errno=%d(%s); "
                "falling back per-request\n", errno, strerror(errno));
    }

    for (i = 0; i < g_count; i++) {
        int rc = g_write_mode ? aio_write(&cbs[i]) : aio_read(&cbs[i]);
        if (rc == 0) {
            submitted++;
        } else if (g_verbose) {
            fprintf(stderr, "[aio-shape] submit idx=%d errno=%d(%s)\n",
                    i, errno, strerror(errno));
            cbs[i].aio_fildes = -1;
        } else {
            cbs[i].aio_fildes = -1;
        }
        if (g_stagger_us > 0) {
            usleep((useconds_t)g_stagger_us);
        }
    }
    return submitted;
}

static int drain_batch(struct aiocb *cbs)
{
    int done = 0;
    int i;

    for (i = 0; i < g_count; i++) {
        int err = aio_error(&cbs[i]);
        ssize_t ret;

        if (cbs[i].aio_fildes < 0) {
            continue;
        }
        if (err == EINPROGRESS) {
            const struct aiocb *one[1] = {&cbs[i]};
            (void)aio_suspend(one, 1, NULL);
            err = aio_error(&cbs[i]);
        }
        ret = aio_return(&cbs[i]);
        if (err == 0 && ret >= 0) {
            done++;
        } else if (g_verbose) {
            fprintf(stderr, "[aio-shape] drain idx=%d err=%d(%s) ret=%zd\n",
                    i, err, strerror(err), ret);
        }
    }
    return done;
}

static int count_pending(struct aiocb *cbs, int *errors_out, int *done_out)
{
    int pending = 0;
    int errors = 0;
    int done = 0;
    int i;

    for (i = 0; i < g_count; i++) {
        int err = aio_error(&cbs[i]);
        if (cbs[i].aio_fildes < 0) {
            continue;
        }
        if (err == EINPROGRESS) {
            pending++;
        } else if (err == 0) {
            done++;
        } else {
            errors++;
        }
    }
    if (errors_out) {
        *errors_out = errors;
    }
    if (done_out) {
        *done_out = done;
    }
    return pending;
}

static int run_trigger_cmd(int round, int pending)
{
    char round_buf[32];
    char pending_buf[32];
    const char *submit_inline = getenv("SKYNECP_AIO_INLINE_TRUSTED_WRITER_SUBMIT");
    int rc;

    if (should_run_inline_trusted_writer() &&
        (!submit_inline || !*submit_inline || strcmp(submit_inline, "0"))) {
        run_inline_trusted_writer(round, pending, "submit");
    }
    if (!g_trigger_cmd || !*g_trigger_cmd) {
        return 0;
    }
    snprintf(round_buf, sizeof(round_buf), "%d", round);
    snprintf(pending_buf, sizeof(pending_buf), "%d", pending);
    setenv("SKYNECP_AIO_SHAPE_ROUND", round_buf, 1);
    setenv("SKYNECP_AIO_SHAPE_PENDING", pending_buf, 1);
    rc = system(g_trigger_cmd);
    if (g_verbose) {
        fprintf(stderr, "[aio-shape] trigger round=%d pending=%d rc=%d cmd=%s\n",
                round, pending, rc, g_trigger_cmd);
    }
    return rc;
}

static void write_ready_file(int round, int submitted, int pending, int done,
                             int errors)
{
    int fd;

    if (!g_ready_file || !*g_ready_file) {
        return;
    }
    fd = open(g_ready_file, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) {
        if (g_verbose) {
            fprintf(stderr, "[aio-shape] ready open %s errno=%d(%s)\n",
                    g_ready_file, errno, strerror(errno));
        }
        return;
    }
    dprintf(fd, "round=%d submitted=%d pending=%d done=%d errors=%d\n",
            round, submitted, pending, done, errors);
    close(fd);
}

int main(int argc, char **argv)
{
    int opt;
    int fd = -1;
    int aux_fd = -1;
    char path[128];
    struct aiocb *cbs = NULL;
    struct aiocb **list = NULL;
    char *bufs = NULL;
    int round;
    int total_submitted = 0;
    int total_done = 0;
    int max_pending_submit = 0;
    int max_pending_hold = 0;
    int root_hits = 0;

    g_ready_file = getenv("SKYNECP_AIO_SHAPE_READY_FILE");
    if (getenv("SKYNECP_AIO_SHAPE_ROOT_PROOF")) {
        g_root_proof_file = getenv("SKYNECP_AIO_SHAPE_ROOT_PROOF");
    }
    if (getenv("SKYNECP_AIO_SHAPE_ROOT_TAG")) {
        g_root_tag = getenv("SKYNECP_AIO_SHAPE_ROOT_TAG");
    }
    while ((opt = getopt(argc, argv, "n:z:r:H:S:C:Npwvh")) != -1) {
        switch (opt) {
        case 'n':
            g_count = (int)parse_long(optarg, 1, 4096, "requests");
            break;
        case 'z':
            g_size = (int)parse_long(optarg, 1, 1048576, "size");
            break;
        case 'r':
            g_rounds = (int)parse_long(optarg, 1, 1000000, "rounds");
            break;
        case 'H':
            g_hold_ms = (int)parse_long(optarg, 0, 3600000, "hold_ms");
            break;
        case 'S':
            g_stagger_us = (int)parse_long(optarg, 0, 10000000,
                                           "submit_stagger_us");
            break;
        case 'C':
            g_trigger_cmd = optarg;
            break;
        case 'N':
            g_nocache = 1;
            break;
        case 'p':
            g_pipe_mode = 1;
            break;
        case 'w':
            g_write_mode = 1;
            break;
        case 'v':
            g_verbose++;
            break;
        case 'h':
        default:
            usage(argv[0]);
            return opt == 'h' ? 0 : 2;
        }
    }

    cbs = calloc((size_t)g_count, sizeof(*cbs));
    list = calloc((size_t)g_count, sizeof(*list));
    bufs = malloc((size_t)g_count * (size_t)g_size);
    if (!cbs || !list || !bufs) {
        perror("allocation");
        free(cbs);
        free(list);
        free(bufs);
        return 1;
    }
    memset(bufs, 0x41, (size_t)g_count * (size_t)g_size);

    if (g_pipe_mode && g_write_mode) {
        fprintf(stderr, "pipe write mode is not supported for held batches\n");
        free(cbs);
        free(list);
        free(bufs);
        return 2;
    }

    if (g_pipe_mode) {
        if (prepare_pipe(&fd, &aux_fd, path, sizeof(path)) != 0) {
            free(cbs);
            free(list);
            free(bufs);
            return 1;
        }
    } else if (prepare_file(&fd, path, sizeof(path)) != 0) {
        free(cbs);
        free(list);
        free(bufs);
        return 1;
    }

    log_line("[aio-shape] requests=%d size=%d rounds=%d hold_ms=%d "
             "stagger_us=%d nocache=%d fd=%s mode=%s uid=%d euid=%d path=%s\n",
             g_count, g_size, g_rounds, g_hold_ms, g_stagger_us,
             g_nocache, g_pipe_mode ? "pipe" : "file",
             g_write_mode ? "write" : "read", getuid(), geteuid(), path);

    for (round = 0; round < g_rounds; round++) {
        int submitted;
        int done;
        int pending_submit;
        int pending_hold;
        int errors_submit = 0;
        int done_submit = 0;
        int errors_hold = 0;
        int done_hold = 0;

        if (!g_pipe_mode && lseek(fd, 0, SEEK_SET) < 0 && g_verbose) {
            perror("lseek round");
        }
        submitted = submit_batch(fd, cbs, list, bufs);
        total_submitted += submitted;
        pending_submit = count_pending(cbs, &errors_submit, &done_submit);
        if (pending_submit > max_pending_submit) {
            max_pending_submit = pending_submit;
        }
        write_ready_file(round, submitted, pending_submit, done_submit,
                         errors_submit);
        (void)run_trigger_cmd(round, pending_submit);
        if (write_root_proof("after-submit")) {
            root_hits++;
        }
        hold_with_inline_trusted_writer(g_hold_ms, round, pending_submit);
        pending_hold = count_pending(cbs, &errors_hold, &done_hold);
        if (pending_hold > max_pending_hold) {
            max_pending_hold = pending_hold;
        }
        complete_pipe_requests(aux_fd);
        done = drain_batch(cbs);
        total_done += done;
        if (g_verbose || round == 0 || round + 1 == g_rounds) {
            log_line("[aio-shape] round=%d submitted=%d "
                     "pending_submit=%d done_submit=%d errors_submit=%d "
                     "pending_hold=%d done_hold=%d errors_hold=%d done=%d\n",
                     round, submitted, pending_submit, done_submit,
                     errors_submit, pending_hold, done_hold, errors_hold,
                     done);
        }
    }

    if (write_root_proof("post")) {
        root_hits++;
    }

    log_line("[aio-shape] done submitted=%d completed=%d "
             "max_pending_submit=%d max_pending_hold=%d root_hits=%d\n",
             total_submitted, total_done, max_pending_submit, max_pending_hold,
             root_hits);

    close(fd);
    if (aux_fd >= 0) {
        close(aux_fd);
    }
    if (!g_pipe_mode) {
        unlink(path);
    }
    free(cbs);
    free(list);
    free(bufs);
    return 0;
}
