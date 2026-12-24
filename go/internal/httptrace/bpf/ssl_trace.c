/* ssl_trace.c — eBPF uprobe program for HTTP URL tracing.
 *
 * Attaches to SSL_write (OpenSSL/BoringSSL), gnutls_record_send (GnuTLS),
 * and go_tls_conn_write (Go crypto/tls) to capture plaintext TLS writes
 * before encryption happens in userspace.  Supports HTTP/1.x and HTTP/2
 * (binary-framed) traffic; HTTP/2 HPACK decoding is performed in userspace.
 *
 * With crypto tracing, it also reassembles the ServerHello records that pass
 * through socket reads and writes, reports what OpenSSL says about its
 * connections, and counts digest and AES key setup calls.
 *
 * Compile for amd64:
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
 *     -I /usr/include/x86_64-linux-gnu -I /usr/include \
 *     -c ssl_trace.c -o ssl_trace_linux_amd64.o
 *
 * Compile for arm64:
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 \
 *     -I /usr/include/aarch64-linux-gnu -I /usr/include \
 *     -c ssl_trace.c -o ssl_trace_linux_arm64.o
 *
 * Requires: kernel >= 5.8 (BPF ring buffer + stable uprobe ABI)
 */

/* Pull in struct pt_regs and __u8/__u32 before including bpf headers. */
#include <linux/types.h>
#include <linux/ptrace.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_BUF_SIZE 4096

/* Older libbpf headers do not have these. */
#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif

/* Caps the 64-bit size var at max in the register that is then passed to a
 * helper. Verifiers as old as 5.15's lose a bound that the compiler checked in
 * a copy of it. */
#define cap_size(var, max)                                  \
    asm volatile("if %[v] <= %[m] goto +1;\n%[v] = %[m]" \
                 : [v] "+r"(var)                            \
                 : [m] "i"(max))

/* Source identifiers embedded in each ring-buffer event. */
#define SOURCE_SSL_WRITE      0
#define SOURCE_GO_TLS_WRITE   1
#define SOURCE_GNUTLS_SEND    2

/* Each SSL write produces one event in the ring buffer.
 * Layout (explicit padding to ensure natural alignment):
 *   offset  0: pid      u32
 *   offset  4: len      u32
 *   offset  8: source   u8
 *   offset  9: pad      u8[7]  (7 bytes to align conn_id to offset 16)
 *   offset 16: conn_id  u64
 *   offset 24: buf      u8[MAX_BUF_SIZE]
 */
struct ssl_event {
    __u32 pid;
    __u32 len;      /* bytes actually captured (capped at MAX_BUF_SIZE) */
    __u8  source;   /* SOURCE_* constant above */
    __u8  pad[7];   /* explicit padding to align conn_id to 8-byte boundary */
    __u64 conn_id;  /* SSL* / session pointer — uniquely identifies the TLS connection */
    __u8  buf[MAX_BUF_SIZE];
};

/* Ring buffer — 4 MB (larger events require more headroom). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

/*
 * PID filter map. Key = TGID in the initial PID namespace (u32).
 * PID_RECORD records the process. PID_FOLLOW_ONLY does not record it, but the
 * processes it starts are recorded: the engine registers itself this way, so
 * that the command is recorded from its first instruction and the engine's own
 * traffic is not. follow_fork and follow_exit keep the map up to date; where
 * they cannot be loaded, the Go side fills it from /proc.
 * If the map is empty AND FLAG_TRACE_ALL is not set, no events are emitted.
 */
#define PID_RECORD      1
#define PID_FOLLOW_ONLY 2

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, __u8);
    __uint(max_entries, 65536);
} pid_filter SEC(".maps");

/*
 * Single-entry config array (index 0 = flags byte).
 * Bit 0 (FLAG_TRACE_ALL): bypass pid_filter, capture everything.
 */
#define FLAG_TRACE_ALL 0x01

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u8);
    __uint(max_entries, 1);
} config_flags SEC(".maps");

/* Reports whether events of the process pid are recorded. */
static __always_inline int is_traced(__u32 pid)
{
    __u32 key0 = 0;
    __u8 *flags = bpf_map_lookup_elem(&config_flags, &key0);
    if (flags && (*flags & FLAG_TRACE_ALL))
        return 1;
    __u8 *state = bpf_map_lookup_elem(&pid_filter, &pid);
    return state && *state == PID_RECORD;
}

/* The number of events dropped because a ring buffer was full, or because the
 * operation counters were. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} lost_events SEC(".maps");

static __always_inline void count_lost(void)
{
    __u32 key0 = 0;
    __u64 *lost = bpf_map_lookup_elem(&lost_events, &key0);
    if (lost)
        __sync_fetch_and_add(lost, 1);
}

/* ── Process tree ────────────────────────────────────────────────────────
 * The Go side loads these three programs on their own, sharing pid_filter,
 * because follow_fork and follow_exit need kernel BTF. Tracing works without
 * them.
 */
typedef struct { int counter; } atomic_t;

struct signal_struct {
    atomic_t live; /* threads of the process that have not exited */
} __attribute__((preserve_access_index));

struct task_struct {
    int tgid;
    struct signal_struct *signal;
} __attribute__((preserve_access_index));

#define CLONE_THREAD 0x00010000

/* Runs in the parent before the new task does. */
SEC("raw_tracepoint/task_newtask")
int follow_fork(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *child = (struct task_struct *)ctx->args[0];
    __u64 clone_flags = ctx->args[1];

    if (clone_flags & CLONE_THREAD)
        return 0;

    __u32 parent = bpf_get_current_pid_tgid() >> 32;
    if (!bpf_map_lookup_elem(&pid_filter, &parent))
        return 0;

    __u32 pid = BPF_CORE_READ(child, tgid);
    __u8 state = PID_RECORD;
    bpf_map_update_elem(&pid_filter, &pid, &state, BPF_ANY);
    return 0;
}

/* Removes a process when its last thread exits, so that another process that
 * is later given the same PID is not recorded. */
SEC("raw_tracepoint/sched_process_exit")
int follow_exit(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    if (BPF_CORE_READ(task, signal, live.counter) != 0)
        return 0;

    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    bpf_map_delete_elem(&pid_filter, &pid);
    return 0;
}

/* The part of struct pid that holds the number of a process in each PID
 * namespace it is visible in, from the initial one (level 0) to its own. */
struct upid {
    int nr;
} __attribute__((preserve_access_index));

struct pid {
    unsigned int level;
    struct upid numbers[1];
} __attribute__((preserve_access_index));

struct task_struct___pid {
    struct pid *thread_pid;
} __attribute__((preserve_access_index));

/* The PID namespace level of the tracer, so that it is told PIDs it can find in
 * its own /proc. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} self_level SEC(".maps");

/* PIDs, as the tracer sees them, of followed processes that started a program. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 64 * 1024);
} exec_events SEC(".maps");

/* Runs in the process that called execve, once the new program is in place and
 * before its first instruction. */
SEC("raw_tracepoint/sched_process_exec")
int follow_exec(struct bpf_raw_tracepoint_args *ctx)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (!bpf_map_lookup_elem(&pid_filter, &tgid))
        return 0;

    __u32 key = 0;
    __u32 *level = bpf_map_lookup_elem(&self_level, &key);
    if (!level)
        return 0;

    struct task_struct___pid *task = (void *)bpf_get_current_task();
    struct pid *pid = BPF_CORE_READ(task, thread_pid);
    if (!pid || *level > BPF_CORE_READ(pid, level))
        return 0;

    /* The size of struct upid differs from the one declared above. */
    struct upid *upid = (void *)__builtin_preserve_access_index(&pid->numbers) +
                        (__u64)*level * bpf_core_type_size(struct upid);
    __u32 nr = BPF_CORE_READ(upid, nr);
    if (!nr)
        return 0;

    if (bpf_ringbuf_output(&exec_events, &nr, sizeof(nr), 0))
        count_lost();
    return 0;
}

/* Run once through BPF_PROG_TEST_RUN, which executes it in the calling
 * process. This gives the caller's TGID as the probes see it, which is not
 * what getpid() returns inside a PID namespace, and the level of that
 * namespace. */
SEC("raw_tracepoint/follow_self")
int follow_self(void *ctx)
{
    __u32 key = 0;
    struct task_struct___pid *task = (void *)bpf_get_current_task();
    __u32 level = BPF_CORE_READ(task, thread_pid, level);
    bpf_map_update_elem(&self_level, &key, &level, BPF_ANY);

    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u8 state = PID_FOLLOW_ONLY;
    return bpf_map_update_elem(&pid_filter, &pid, &state, BPF_ANY) != 0;
}

/* ── Go ABI helpers ───────────────────────────────────────────────────────
 * Go 1.17+ uses a register-based calling convention that differs from the
 * C/System-V ABI on AMD64. On AMD64 Go assigns arguments in:
 *   AX(RAX), BX(RBX), CX(RCX), DI(RDI), SI(RSI), R8, R9, R10, R11
 * so for (*Conn).Write(b []byte):
 *   receiver *Conn = AX, b.Data = BX, b.Len = CX
 *
 * On ARM64 the Go ABI matches the C ABI for the first few arguments
 * (R0=receiver, R1=b.Data, R2=b.Len), so we can use PT_REGS_PARM*.
 */
#if defined(__TARGET_ARCH_x86)
/* Go AMD64 ABI: receiver=rax, b.Data=rbx, b.Len=rcx
 * rcx = PT_REGS_PARM4 in C calling convention (rcx is 4th C arg).
 * Use long names since we get the UAPI struct from linux/ptrace.h. */
#define GO_SLICE_DATA_REG(ctx) ((ctx)->rbx)
#define GO_SLICE_LEN_REG(ctx)  PT_REGS_PARM4(ctx)
#elif defined(__TARGET_ARCH_arm64)
/* ARM64 Go ABI = C ABI for first args: R0=receiver, R1=ptr, R2=len */
#define GO_SLICE_DATA_REG(ctx) PT_REGS_PARM2(ctx)
#define GO_SLICE_LEN_REG(ctx)  PT_REGS_PARM3(ctx)
#else
/* Unsupported architecture — probes will be compiled as no-ops. */
#define GO_SLICE_DATA_REG(ctx) (0UL)
#define GO_SLICE_LEN_REG(ctx)  (0UL)
#endif

/* Shared capture logic used by all three probes.
 * conn_id is the TLS connection pointer (SSL* / session handle) cast to u64;
 * userspace uses it to key per-connection HPACK decoder state for HTTP/2. */
static __always_inline int capture(void *buf_ptr, __u32 buf_len, __u8 source, __u64 conn_id)
{
    if (!buf_ptr || buf_len == 0)
        return 0;

    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (!is_traced(pid))
        return 0;

    struct ssl_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        count_lost();
        return 0;
    }

    /* Only the bytes of the write are read: what follows them may not be
     * mapped. */
    __u64 len = buf_len;
    cap_size(len, MAX_BUF_SIZE);

    ev->pid     = pid;
    ev->len     = len;
    ev->source  = source;
    __builtin_memset(ev->pad, 0, sizeof(ev->pad));
    ev->conn_id = conn_id;

    if (bpf_probe_read_user(ev->buf, len, buf_ptr) < 0) {
        bpf_ringbuf_discard(ev, 0);
        return 0;
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

/* ── Writes that may have to be repeated ─────────────────────────────────
 * On a non-blocking connection a call fails when the library has to wait, for
 * the handshake for example, and the caller repeats it with the same data. A
 * write is therefore recorded when it returns, with what the library took.
 *
 * The stack pointer tells apart the calls of a thread that are nested: the
 * connection to an HTTPS proxy carries the writes of another connection.
 */
struct write_key {
    __u64 pid_tgid;
    __u64 sp;
};

struct write_args {
    __u64 conn_id;
    __u64 buf;
    __u64 written; /* SSL_write_ex: where it stores the number of bytes;
                    * gnutls_record_send: the size of the data */
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct write_key);
    __type(value, struct write_args);
    __uint(max_entries, 4096);
} write_calls SEC(".maps");

/* The return address lies on the stack of x86, and is gone on return. */
#if defined(__TARGET_ARCH_x86)
#define RETURN_ADDRESS_SIZE 8
#else
#define RETURN_ADDRESS_SIZE 0
#endif

static __always_inline int write_enter(struct pt_regs *ctx, __u64 written)
{
    struct write_key key = {
        .pid_tgid = bpf_get_current_pid_tgid(),
        .sp = PT_REGS_SP(ctx) + RETURN_ADDRESS_SIZE,
    };
    struct write_args args = {
        .conn_id = (unsigned long)PT_REGS_PARM1(ctx),
        .buf = (unsigned long)PT_REGS_PARM2(ctx),
        .written = written,
    };
    if (is_traced(key.pid_tgid >> 32))
        bpf_map_update_elem(&write_calls, &key, &args, BPF_ANY);
    return 0;
}

/* Copies the arguments of the call that returns, and reports whether they are
 * known. */
static __always_inline int write_exit(struct pt_regs *ctx, struct write_args *args)
{
    struct write_key key = {
        .pid_tgid = bpf_get_current_pid_tgid(),
        .sp = PT_REGS_SP(ctx),
    };
    struct write_args *saved = bpf_map_lookup_elem(&write_calls, &key);
    if (!saved)
        return 0;
    *args = *saved;
    bpf_map_delete_elem(&write_calls, &key);
    return 1;
}

/* ── OpenSSL / BoringSSL ─────────────────────────────────────────────────
 * int SSL_write(SSL *ssl, const void *buf, int num)
 * Returns the number of bytes written, or 0 or less. SSL* is the conn_id that
 * keys the HPACK state of the connection.
 */
SEC("uprobe/SSL_write")
int probe_ssl_write_entry(struct pt_regs *ctx)
{
    return write_enter(ctx, 0);
}

SEC("uretprobe/SSL_write")
int probe_ssl_write(struct pt_regs *ctx)
{
    struct write_args args;
    int written = (int)PT_REGS_RC(ctx);
    if (!write_exit(ctx, &args) || written <= 0)
        return 0;
    return capture((void *)(unsigned long)args.buf, written, SOURCE_SSL_WRITE, args.conn_id);
}

/* int SSL_write_ex(SSL *s, const void *buf, size_t num, size_t *written)
 * Returns 1 on success.
 */
SEC("uprobe/SSL_write_ex")
int probe_ssl_write_ex_entry(struct pt_regs *ctx)
{
    return write_enter(ctx, (unsigned long)PT_REGS_PARM4(ctx));
}

SEC("uretprobe/SSL_write_ex")
int probe_ssl_write_ex(struct pt_regs *ctx)
{
    struct write_args args;
    __u64 written = 0;
    if (!write_exit(ctx, &args) || (int)PT_REGS_RC(ctx) != 1)
        return 0;
    if (bpf_probe_read_user(&written, sizeof(written), (void *)(unsigned long)args.written) < 0)
        return 0;
    if (written > MAX_BUF_SIZE)
        written = MAX_BUF_SIZE;
    return capture((void *)(unsigned long)args.buf, written, SOURCE_SSL_WRITE, args.conn_id);
}

/* ── GnuTLS ─────────────────────────────────────────────────────────────
 * ssize_t gnutls_record_send(session, const void *data, size_t sizeofdata)
 * Returns the number of bytes sent, or a negative error. With one of the two
 * below, GnuTLS has queued the data already, and the caller repeats the call
 * with the same data or with none. The first call is recorded and the
 * repetitions are not.
 */
#define GNUTLS_E_AGAIN       (-28)
#define GNUTLS_E_INTERRUPTED (-52)

struct gnutls_key {
    __u64 pid;
    __u64 session;
};

/* The sessions with queued data. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct gnutls_key);
    __type(value, __u8);
    __uint(max_entries, 4096);
} gnutls_queued SEC(".maps");

SEC("uprobe/gnutls_record_send")
int probe_gnutls_send_entry(struct pt_regs *ctx)
{
    return write_enter(ctx, (unsigned long)PT_REGS_PARM3(ctx));
}

SEC("uretprobe/gnutls_record_send")
int probe_gnutls_send(struct pt_regs *ctx)
{
    struct write_args args;
    __s64 sent = (__s64)PT_REGS_RC(ctx);
    if (!write_exit(ctx, &args))
        return 0;

    struct gnutls_key key = {
        .pid = bpf_get_current_pid_tgid() >> 32,
        .session = args.conn_id,
    };
    int repeated = bpf_map_lookup_elem(&gnutls_queued, &key) != 0;
    if (sent == GNUTLS_E_AGAIN || sent == GNUTLS_E_INTERRUPTED) {
        __u8 queued = 1;
        if (!repeated)
            bpf_map_update_elem(&gnutls_queued, &key, &queued, BPF_ANY);
        sent = args.written;
    } else if (repeated) {
        bpf_map_delete_elem(&gnutls_queued, &key);
    }
    if (repeated || sent <= 0)
        return 0;
    if (sent > MAX_BUF_SIZE)
        sent = MAX_BUF_SIZE;
    return capture((void *)(unsigned long)args.buf, sent, SOURCE_GNUTLS_SEND, args.conn_id);
}

/* The address of a session that ends can be given to the next one. */
SEC("uprobe/gnutls_deinit")
int probe_gnutls_deinit(struct pt_regs *ctx)
{
    struct gnutls_key key = {
        .pid = bpf_get_current_pid_tgid() >> 32,
        .session = (unsigned long)PT_REGS_PARM1(ctx),
    };
    bpf_map_delete_elem(&gnutls_queued, &key);
    return 0;
}

/* ── Go crypto/tls (*Conn).Write ─────────────────────────────────────────
 * func (c *Conn) Write(b []byte) (int, error)
 * It blocks, so a call is never repeated and can be recorded at its entry. A
 * return probe would break Go, which moves its stacks.
 * The symbol name "go_tls_conn_write" is a placeholder; the Go loader
 * resolves the real mangled symbol from the target binary's symbol table.
 * The receiver pointer (*Conn) serves as conn_id.
 */
SEC("uprobe/go_tls_conn_write")
int probe_go_tls_write(struct pt_regs *ctx)
{
#if defined(__TARGET_ARCH_x86)
    __u64  conn_id = (unsigned long)(ctx)->rax;  /* Go AMD64: receiver = rax */
#elif defined(__TARGET_ARCH_arm64)
    __u64  conn_id = (unsigned long)PT_REGS_PARM1(ctx);  /* ARM64: receiver = R0 */
#else
    __u64  conn_id = 0;
#endif
    void  *buf_ptr = (void *)(unsigned long)GO_SLICE_DATA_REG(ctx);
    __u32  buf_len = (__u32)(unsigned long)GO_SLICE_LEN_REG(ctx);
    return capture(buf_ptr, buf_len, SOURCE_GO_TLS_WRITE, conn_id);
}

/* ── Cipher events ──────────────────────────────────────────────────────
 * A separate ring buffer carries what is learned about TLS negotiations, so
 * that the plaintext of busy connections cannot crowd it out.
 */
#define MAX_CIPHER_NAME 128

/* Values of cipher_event.kind. The Go side (httptrace_linux.go) has the same. */
enum cipher_event_kind {
    EVENT_HANDSHAKE      = 1, /* conn_id = fd, value = bytes of data */
    EVENT_CURRENT_CIPHER = 2, /* conn_id = SSL*, cipher = SSL_CIPHER* */
    EVENT_CIPHER_NAME    = 3, /* cipher = SSL_CIPHER*, data = suite name */
    EVENT_CIPHER_BITS    = 4, /* cipher = SSL_CIPHER*, value = secret bits */
    EVENT_VERSION        = 5, /* conn_id = SSL*, data = version string */
};

/* Layout:
 *   offset  0: pid      u32
 *   offset  4: kind     u32
 *   offset  8: conn_id  u64
 *   offset 16: cipher   u64
 *   offset 24: value    u32
 *   offset 28: data     u8[128]
 *   total 160 bytes
 */
struct cipher_event {
    __u32 pid;
    __u32 kind;
    __u64 conn_id;
    __u64 cipher;
    __u32 value;
    __u8  data[MAX_CIPHER_NAME];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);  /* 256 KB — small events, ample headroom */
} cipher_events SEC(".maps");

/* A function of its own, so that the object's BTF describes the event. */
static __noinline int init_cipher_event(struct cipher_event *ev, __u32 kind)
{
    if (!ev)
        return 0;
    __builtin_memset(ev, 0, sizeof(*ev));
    ev->pid = bpf_get_current_pid_tgid() >> 32;
    ev->kind = kind;
    return 0;
}

static __always_inline struct cipher_event *new_cipher_event(__u32 kind)
{
    struct cipher_event *ev = bpf_ringbuf_reserve(&cipher_events, sizeof(*ev), 0);
    if (!ev) {
        count_lost();
        return 0;
    }
    init_cipher_event(ev, kind);
    return ev;
}

/* ── OpenSSL Cipher Detection ────────────────────────────────────────────
 * const SSL_CIPHER *SSL_get_current_cipher(const SSL *ssl)
 * const char *SSL_CIPHER_get_name(const SSL_CIPHER *cipher)
 * int SSL_CIPHER_get_bits(const SSL_CIPHER *cipher, int *alg_bits)
 * const char *SSL_get_version(const SSL *ssl)
 *
 * Userspace links the suite to the connection through the SSL_CIPHER pointer.
 * The return probes cannot read the arguments on every kernel, so the entry
 * probes save the one they need.
 */
struct ssl_arg_key {
    __u64 pid_tgid;
    __u64 kind;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct ssl_arg_key);
    __type(value, __u64);
    __uint(max_entries, 4096);
} ssl_args SEC(".maps");

static __always_inline int ssl_enter(__u64 arg, __u64 kind)
{
    struct ssl_arg_key key = { .pid_tgid = bpf_get_current_pid_tgid(), .kind = kind };
    if (is_traced(key.pid_tgid >> 32))
        bpf_map_update_elem(&ssl_args, &key, &arg, BPF_ANY);
    return 0;
}

static __always_inline int ssl_exit(__u64 *arg, __u64 kind)
{
    struct ssl_arg_key key = { .pid_tgid = bpf_get_current_pid_tgid(), .kind = kind };
    __u64 *saved = bpf_map_lookup_elem(&ssl_args, &key);
    if (!saved)
        return 0;
    *arg = *saved;
    bpf_map_delete_elem(&ssl_args, &key);
    return 1;
}

/* Submits an event whose data is the C string str. */
static __always_inline void submit_string(__u32 kind, __u64 conn_id, __u64 cipher, const char *str)
{
    if (!str)
        return;
    struct cipher_event *ev = new_cipher_event(kind);
    if (!ev)
        return;
    ev->conn_id = conn_id;
    ev->cipher = cipher;
    if (bpf_probe_read_user_str(ev->data, sizeof(ev->data), str) < 0) {
        bpf_ringbuf_discard(ev, 0);
        return;
    }
    bpf_ringbuf_submit(ev, 0);
}

SEC("uprobe/SSL_get_current_cipher")
int probe_ssl_cipher_entry(struct pt_regs *ctx)
{
    return ssl_enter((unsigned long)PT_REGS_PARM1(ctx), EVENT_CURRENT_CIPHER);
}

SEC("uretprobe/SSL_get_current_cipher")
int probe_ssl_cipher(struct pt_regs *ctx)
{
    __u64 conn_id;
    __u64 cipher = (unsigned long)PT_REGS_RC(ctx);
    if (!ssl_exit(&conn_id, EVENT_CURRENT_CIPHER) || !cipher)
        return 0;

    struct cipher_event *ev = new_cipher_event(EVENT_CURRENT_CIPHER);
    if (!ev)
        return 0;
    ev->conn_id = conn_id;
    ev->cipher = cipher;
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("uprobe/SSL_CIPHER_get_name")
int probe_ssl_cipher_name_entry(struct pt_regs *ctx)
{
    return ssl_enter((unsigned long)PT_REGS_PARM1(ctx), EVENT_CIPHER_NAME);
}

SEC("uretprobe/SSL_CIPHER_get_name")
int probe_ssl_cipher_name(struct pt_regs *ctx)
{
    __u64 cipher;
    if (ssl_exit(&cipher, EVENT_CIPHER_NAME))
        submit_string(EVENT_CIPHER_NAME, 0, cipher, (const char *)PT_REGS_RC(ctx));
    return 0;
}

SEC("uprobe/SSL_CIPHER_get_bits")
int probe_ssl_cipher_bits_entry(struct pt_regs *ctx)
{
    return ssl_enter((unsigned long)PT_REGS_PARM1(ctx), EVENT_CIPHER_BITS);
}

SEC("uretprobe/SSL_CIPHER_get_bits")
int probe_ssl_cipher_bits(struct pt_regs *ctx)
{
    __u64 cipher;
    int bits = (int)PT_REGS_RC(ctx);
    if (!ssl_exit(&cipher, EVENT_CIPHER_BITS) || bits <= 0)
        return 0;

    struct cipher_event *ev = new_cipher_event(EVENT_CIPHER_BITS);
    if (!ev)
        return 0;
    ev->cipher = cipher;
    ev->value = bits;
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("uprobe/SSL_get_version")
int probe_ssl_version_entry(struct pt_regs *ctx)
{
    return ssl_enter((unsigned long)PT_REGS_PARM1(ctx), EVENT_VERSION);
}

SEC("uretprobe/SSL_get_version")
int probe_ssl_version(struct pt_regs *ctx)
{
    __u64 conn_id;
    if (ssl_exit(&conn_id, EVENT_VERSION))
        submit_string(EVENT_VERSION, conn_id, 0, (const char *)PT_REGS_RC(ctx));
    return 0;
}

/* ── ServerHello reassembly ──────────────────────────────────────────────
 * TLS libraries read a record's 5-byte header apart from its body, and a peer
 * may send it a byte at a time. The first HS_MAX bytes of a record that starts
 * like a ServerHello are therefore collected per file descriptor and direction
 * until the whole record, or HS_MAX bytes of it, have passed.
 */
#define HS_MAX     128
#define MAX_IOVECS 4

struct hs_key {
    __u32 tgid;
    __u32 fd;
    __u32 dir; /* 0 read, 1 write */
};

struct hs_state {
    __u32 len;
    /* Twice HS_MAX, so that the verifier can bound a copy of up to HS_MAX
     * bytes to an offset below HS_MAX. */
    __u8 data[2 * HS_MAX];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct hs_key);
    __type(value, struct hs_state);
    __uint(max_entries, 4096);
} hs_states SEC(".maps");

/* Where a record is assembled that may be complete at once. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct hs_state);
    __uint(max_entries, 1);
} hs_scratch SEC(".maps");

/* Adds the n bytes at buf to the record of key. Returns 1 when they do not
 * continue the bytes held, which are then dropped: the caller tries again with
 * buf as the start of a record. */
static __noinline int feed_once(struct hs_key *key, __u64 buf, __u64 n)
{
    if (!key)
        return 0;

    __u32 key0 = 0;
    struct hs_state *st = bpf_map_lookup_elem(&hs_states, key);
    int stored = st != 0;
    if (!stored) {
        __u8 first = 0;
        if (bpf_probe_read_user(&first, 1, (void *)buf) < 0 || first != 0x16)
            return 0;
        st = bpf_map_lookup_elem(&hs_scratch, &key0);
        if (!st)
            return 0;
        st->len = 0;
    }

    __u32 len = st->len & (HS_MAX - 1);
    __u64 size = n;
    cap_size(size, HS_MAX);
    if (size > HS_MAX - len)
        size = HS_MAX - len;
    cap_size(size, HS_MAX);
    if (bpf_probe_read_user(&st->data[len], size, (void *)buf) < 0)
        goto reject;

    __u32 have = len + size;
    /* Record type, major version and handshake type, as far as they are in. */
    if (st->data[0] != 0x16 || (have > 1 && st->data[1] != 0x03) ||
        (have > 5 && st->data[5] != 0x02))
        goto reject;

    if (have > 5) {
        __u64 need = 5 + ((__u32)st->data[3] << 8 | st->data[4]);
        cap_size(need, HS_MAX);
        if (have >= need) {
            struct cipher_event *ev = new_cipher_event(EVENT_HANDSHAKE);
            if (ev) {
                ev->conn_id = key->fd;
                ev->value = need;
                cap_size(need, HS_MAX);
                bpf_probe_read_kernel(ev->data, need, st->data);
                bpf_ringbuf_submit(ev, 0);
            }
            if (stored)
                bpf_map_delete_elem(&hs_states, key);
            return 0;
        }
    }

    st->len = have;
    if (!stored)
        bpf_map_update_elem(&hs_states, key, st, BPF_ANY);
    return 0;

reject:
    if (stored)
        bpf_map_delete_elem(&hs_states, key);
    return stored;
}

static __always_inline void feed(struct hs_key *key, __u64 buf, __u64 n)
{
    if (n && feed_once(key, buf, n))
        feed_once(key, buf, n);
}

/* Feeds the first left bytes of an iovec array. */
static __always_inline void feed_iovecs(struct hs_key *key, __u64 iov, __u64 count, __u64 left)
{
    for (int i = 0; i < MAX_IOVECS; i++) {
        struct {
            __u64 base;
            __u64 len;
        } vec;

        if (i >= count || !left)
            return;
        if (bpf_probe_read_user(&vec, sizeof(vec), (void *)(iov + i * sizeof(vec))) < 0)
            return;
        __u64 n = vec.len < left ? vec.len : left;
        feed(key, vec.base, n);
        left -= n;
    }
}

/* ── Socket I/O ──────────────────────────────────────────────────────────
 * Two raw tracepoints see every system call of the host. Those that move data
 * through a descriptor feed the reassembly. Unlike the tracepoints of the single
 * system calls, these can be attached without tracefs, which containers lack.
 */
#if defined(__TARGET_ARCH_x86)
#define NR_READ     0
#define NR_WRITE    1
#define NR_CLOSE    3
#define NR_READV    19
#define NR_WRITEV   20
#define NR_CONNECT  42
#define NR_SENDTO   44
#define NR_RECVFROM 45
#define NR_SENDMSG  46
#define NR_RECVMSG  47
#elif defined(__TARGET_ARCH_arm64)
#define NR_CLOSE    57
#define NR_READ     63
#define NR_WRITE    64
#define NR_READV    65
#define NR_WRITEV   66
#define NR_CONNECT  203
#define NR_SENDTO   206
#define NR_RECVFROM 207
#define NR_SENDMSG  211
#define NR_RECVMSG  212
#else
#error "unsupported architecture"
#endif

/* What the buffer argument of a system call points to. */
enum io_layout {
    IO_BUFFER = 1,
    IO_IOVECS,
    IO_MSGHDR,
};

#define MSG_PEEK 0x2

struct io_args {
    __u64 ptr;
    __u64 count; /* iovecs, for IO_IOVECS */
    __u32 fd;
    __u16 layout;
    __u16 dir;   /* as in struct hs_key */
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct io_args);
    __uint(max_entries, 10240);
} io_args_map SEC(".maps");

/* Drops the partial records of a descriptor that is closed or connected. */
static __always_inline int forget_fd(__u64 fd)
{
    struct hs_key key = { .tgid = bpf_get_current_pid_tgid() >> 32, .fd = fd };
    bpf_map_delete_elem(&hs_states, &key);
    key.dir = 1;
    bpf_map_delete_elem(&hs_states, &key);
    return 0;
}

/* Reads the first four arguments of a system call from the registers the kernel
 * saved for it. */
static __always_inline int syscall_args(const void *saved, __u64 args[4])
{
#if defined(__TARGET_ARCH_x86)
    struct pt_regs regs;
    if (bpf_probe_read_kernel(&regs, sizeof(regs), saved) < 0)
        return 0;
    args[0] = regs.rdi;
    args[1] = regs.rsi;
    args[2] = regs.rdx;
    args[3] = regs.r10;
    return 1;
#else
    /* struct pt_regs starts with x0 to x30. */
    return bpf_probe_read_kernel(args, 4 * sizeof(args[0]), saved) == 0;
#endif
}

/* args: struct pt_regs *regs, long id */
SEC("raw_tracepoint/sys_enter")
int trace_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    struct io_args io = {};

    switch (ctx->args[1]) {
    case NR_READ:
    case NR_RECVFROM:
        io.layout = IO_BUFFER;
        break;
    case NR_READV:
        io.layout = IO_IOVECS;
        break;
    case NR_RECVMSG:
        io.layout = IO_MSGHDR;
        break;
    case NR_WRITE:
    case NR_SENDTO:
        io.layout = IO_BUFFER;
        io.dir = 1;
        break;
    case NR_WRITEV:
        io.layout = IO_IOVECS;
        io.dir = 1;
        break;
    case NR_SENDMSG:
        io.layout = IO_MSGHDR;
        io.dir = 1;
        break;
    case NR_CONNECT:
    case NR_CLOSE:
        break;
    default:
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 args[4] = {};
    if (!is_traced(pid_tgid >> 32) || !syscall_args((void *)ctx->args[0], args))
        return 0;

    if (!io.layout)
        return forget_fd(args[0]);

    /* Peeked bytes are read again. */
    if ((ctx->args[1] == NR_RECVFROM && (args[3] & MSG_PEEK)) ||
        (ctx->args[1] == NR_RECVMSG && (args[2] & MSG_PEEK)))
        return 0;

    io.fd = args[0];
    io.ptr = args[1];
    io.count = args[2];
    bpf_map_update_elem(&io_args_map, &pid_tgid, &io, BPF_ANY);
    return 0;
}

/* args: struct pt_regs *regs, long ret */
SEC("raw_tracepoint/sys_exit")
int trace_sys_exit(struct bpf_raw_tracepoint_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct io_args *saved = bpf_map_lookup_elem(&io_args_map, &pid_tgid);
    if (!saved)
        return 0;
    struct io_args io = *saved;
    bpf_map_delete_elem(&io_args_map, &pid_tgid);

    long ret = ctx->args[1];
    if (ret <= 0)
        return 0;

    struct hs_key key = { .tgid = pid_tgid >> 32, .fd = io.fd, .dir = io.dir };

    if (io.layout == IO_BUFFER) {
        feed(&key, io.ptr, ret);
        return 0;
    }
    if (io.layout == IO_MSGHDR) {
        /* msg_iov and msg_iovlen of struct user_msghdr */
        __u64 msg[2];
        if (bpf_probe_read_user(msg, sizeof(msg), (void *)(io.ptr + 16)) < 0)
            return 0;
        io.ptr = msg[0];
        io.count = msg[1];
    }
    feed_iovecs(&key, io.ptr, io.count, ret);
    return 0;
}

/* ── Digest and AES key setup calls ──────────────────────────────────────
 * Counted in a map and read once at the end: a busy process calls them far too
 * often to report each call.
 */
struct crypto_op_key {
    __u32 pid;
    __u32 algo;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct crypto_op_key);
    __type(value, __u64);
    __uint(max_entries, 16384);
} crypto_ops SEC(".maps");

static __always_inline void record_crypto_op(__u32 algo)
{
    struct crypto_op_key key = { .pid = bpf_get_current_pid_tgid() >> 32, .algo = algo };

    if (!is_traced(key.pid))
        return;

    __u64 *count = bpf_map_lookup_elem(&crypto_ops, &key);
    if (!count) {
        __u64 one = 1;
        if (bpf_map_update_elem(&crypto_ops, &key, &one, BPF_NOEXIST) == 0)
            return;
        /* Another thread added it first, or the map is full. */
        count = bpf_map_lookup_elem(&crypto_ops, &key);
        if (!count) {
            count_lost();
            return;
        }
    }
    __sync_fetch_and_add(count, 1);
}

SEC("uprobe/crypto_md5")
int probe_crypto_md5(struct pt_regs *ctx) {
    record_crypto_op(1);
    return 0;
}

SEC("uprobe/crypto_sha1")
int probe_crypto_sha1(struct pt_regs *ctx) {
    record_crypto_op(2);
    return 0;
}

SEC("uprobe/crypto_sha256")
int probe_crypto_sha256(struct pt_regs *ctx) {
    record_crypto_op(3);
    return 0;
}

SEC("uprobe/crypto_sha512")
int probe_crypto_sha512(struct pt_regs *ctx) {
    record_crypto_op(4);
    return 0;
}

SEC("uprobe/crypto_aes_enc")
int probe_crypto_aes_enc(struct pt_regs *ctx) {
    record_crypto_op(5);
    return 0;
}

SEC("uprobe/crypto_aes_dec")
int probe_crypto_aes_dec(struct pt_regs *ctx) {
    record_crypto_op(6);
    return 0;
}

SEC("uprobe/crypto_sha224")
int probe_crypto_sha224(struct pt_regs *ctx) {
    record_crypto_op(7);
    return 0;
}

SEC("uprobe/crypto_sha384")
int probe_crypto_sha384(struct pt_regs *ctx) {
    record_crypto_op(8);
    return 0;
}

char _license[] SEC("license") = "GPL";
