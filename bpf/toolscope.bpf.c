// SPDX-License-Identifier: GPL-2.0-only OR MIT
// The kernel requires a GPL-compatible license for helpers such as
// bpf_d_path; "Dual MIT/GPL" is one, so this file is dual-licensed.
// Toolscope: per-tool-call file, exec and connect policy for MCP server processes.
//
// A process is enforced when its cgroup id has an entry in `scopes`. Everything
// else on the machine is left alone. Userspace rewrites `path_rules` and
// `net_rules` for that cgroup before each tool call and after each response.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef int __s32;
typedef long long __s64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define __always_inline inline __attribute__((always_inline))

// Kernel types, relocated against the running kernel's BTF (CO-RE), so only
// the fields used here are declared.
struct path { void *mnt; void *dentry; } __attribute__((preserve_access_index));
struct file {
	struct path f_path;
	unsigned int f_flags;
	unsigned int f_mode;
} __attribute__((preserve_access_index));
struct socket { short type; } __attribute__((preserve_access_index));
struct sockaddr;

// BPF helpers, by their stable ids (include/uapi/linux/bpf.h).
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *src) = (void *)113;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) = (void *)133;
static long (*bpf_d_path)(struct path *path, char *buf, __u32 sz) = (void *)147;

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_RINGBUF 27

#define EPERM 1
#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define AF_NETLINK 16

#define FMODE_READ 0x1
#define FMODE_WRITE 0x2
#define FMODE_EXEC 0x20  // also __FMODE_EXEC in f_flags for execve opens

#define PERM_READ 1
#define PERM_WRITE 2
#define PERM_EXEC 4

#define PATH_MAX_B 256

#define EV_OPEN 1
#define EV_CONNECT 2

#define MODE_ENFORCE 1
#define MODE_AUDIT 2  // log what would be refused, refuse nothing

struct scope {
	__u32 enforce;  // MODE_ENFORCE or MODE_AUDIT
	__u32 call;  // sequence number of the tool call in flight, 0 when idle
};

struct path_key {
	__u64 cgid;
	__u32 len;  // bytes of path that count; the rest is zero
	__u32 pad;
	char path[PATH_MAX_B];
};

struct net_key {
	__u64 cgid;
	__u16 port;  // network byte order; 0 means any port
	__u8 family; // AF_INET or AF_INET6 (v4-mapped v6 is stored as AF_INET)
	__u8 pad[5];
	__u8 addr[16];
};

struct event {
	__u64 cgid;
	__u32 pid;
	__u32 kind;
	__u32 need;
	__u32 call;
	__u16 port;
	__u8 family;
	__u8 pad;
	__u8 addr[16];
	char path[PATH_MAX_B];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, struct scope);
} scopes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct path_key);
	__type(value, __u8);
} path_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct net_key);
	__type(value, __u8);
} net_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct path_key);
} scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

char LICENSE[] SEC("license") = "Dual MIT/GPL";

static __always_inline struct scope *enforced(__u64 cgid)
{
	struct scope *s = bpf_map_lookup_elem(&scopes, &cgid);
	return s && s->enforce ? s : 0;
}

static __always_inline int refuse(struct scope *s)
{
	return s->enforce == MODE_AUDIT ? 0 : -EPERM;
}

// Whether the longest rule that is a prefix of k->path (at a '/' boundary) or
// equal to it grants `need`. Walks back from the end, zeroing the tail so each
// shorter prefix is a valid zero-padded key. Destroys k->path.
static __always_inline int path_allowed(struct path_key *k, __u32 len, __u8 need)
{
	__u8 *perm;

	k->len = len;
	perm = bpf_map_lookup_elem(&path_rules, k);
	if (perm && (*perm & need) == need)
		return 1;

	for (int i = 0; i < PATH_MAX_B; i++) {
		int j = (int)len - 1 - i;
		if (j < 0)
			break;
		j &= PATH_MAX_B - 1;
		if (k->path[j] == '/') {
			k->len = j + 1;
			perm = bpf_map_lookup_elem(&path_rules, k);
			if (perm && (*perm & need) == need)
				return 1;
		}
		k->path[j] = 0;
	}
	return 0;
}

SEC("lsm.s/file_open")
int ts_file_open(__u64 *ctx)
{
	struct file *file = (struct file *)ctx[0];
	int prev = (int)ctx[1];
	__u64 cgid = bpf_get_current_cgroup_id();
	__u32 zero = 0;
	struct path_key *k;
	struct scope *sc;
	struct event *ev;
	__u8 need = 0;
	long n;

	if (prev)
		return prev;
	sc = enforced(cgid);
	if (!sc)
		return 0;

	if (file->f_mode & FMODE_READ)
		need |= PERM_READ;
	if (file->f_mode & FMODE_WRITE)
		need |= PERM_WRITE;
	if ((file->f_mode & FMODE_EXEC) || (file->f_flags & FMODE_EXEC))
		need |= PERM_EXEC;
	if (!need)
		return 0;

	k = bpf_map_lookup_elem(&scratch, &zero);
	if (!k)
		return -EPERM;
	k->cgid = cgid;
	k->pad = 0;

	n = bpf_d_path(&file->f_path, k->path, PATH_MAX_B);
	if (n <= 0 || n > PATH_MAX_B)
		return refuse(sc);  // too long or unresolvable: refuse rather than guess
	// bpf_d_path builds the path at the end of the buffer and moves it to the
	// start, so a copy stays in the tail; rule keys are zero after the path.
	for (int i = 0; i < PATH_MAX_B; i++)
		if (i >= n - 1)
			k->path[i] = 0;
	if (k->path[0] != '/')
		return 0;  // anonymous files such as pipe:[] and anon_inode:[]

	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (ev)
		bpf_probe_read_kernel(ev->path, PATH_MAX_B, k->path);

	if (path_allowed(k, (__u32)n - 1, need)) {
		if (ev)
			bpf_ringbuf_discard(ev, 0);
		return 0;
	}

	if (ev) {
		ev->cgid = cgid;
		ev->pid = bpf_get_current_pid_tgid() >> 32;
		ev->kind = EV_OPEN;
		ev->need = need;
		ev->call = sc->call;
		ev->port = 0;
		ev->family = 0;
		bpf_ringbuf_submit(ev, 0);
	}
	return refuse(sc);
}

SEC("lsm/socket_connect")
int ts_socket_connect(__u64 *ctx)
{
	struct sockaddr *addr = (struct sockaddr *)ctx[1];
	int prev = (int)ctx[3];
	__u64 cgid = bpf_get_current_cgroup_id();
	struct net_key k = {};
	struct scope *sc;
	struct event *ev;
	__u16 family = 0;
	__u8 *ok;

	if (prev)
		return prev;
	sc = enforced(cgid);
	if (!sc)
		return 0;

	bpf_probe_read_kernel(&family, sizeof(family), addr);
	if (family == AF_UNIX || family == AF_NETLINK)
		return 0;

	k.cgid = cgid;
	if (family == AF_INET) {
		k.family = AF_INET;
		bpf_probe_read_kernel(&k.port, 2, (char *)addr + 2);
		bpf_probe_read_kernel(k.addr, 4, (char *)addr + 4);
	} else if (family == AF_INET6) {
		bpf_probe_read_kernel(&k.port, 2, (char *)addr + 2);
		bpf_probe_read_kernel(k.addr, 16, (char *)addr + 8);
		// ::ffff:a.b.c.d reaches an IPv4 host, so check it as that host.
		__u64 lo = 0;
		__u32 mid = 0;
		bpf_probe_read_kernel(&lo, 8, k.addr);
		bpf_probe_read_kernel(&mid, 4, k.addr + 8);
		if (lo == 0 && mid == 0xffff0000) {
			k.family = AF_INET;
			bpf_probe_read_kernel(k.addr, 4, (char *)addr + 20);
			for (int i = 4; i < 16; i++)
				k.addr[i] = 0;
		} else {
			k.family = AF_INET6;
		}
	} else {
		k.family = (__u8)family;  // any other family has no rules, so it is refused
	}

	ok = bpf_map_lookup_elem(&net_rules, &k);
	if (ok)
		return 0;
	__u16 port = k.port;
	k.port = 0;
	ok = bpf_map_lookup_elem(&net_rules, &k);
	if (ok)
		return 0;

	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (ev) {
		ev->cgid = cgid;
		ev->pid = bpf_get_current_pid_tgid() >> 32;
		ev->kind = EV_CONNECT;
		ev->need = 0;
		ev->call = sc->call;
		ev->port = port;
		ev->family = k.family;
		bpf_probe_read_kernel(ev->addr, 16, k.addr);
		ev->path[0] = 0;
		bpf_ringbuf_submit(ev, 0);
	}
	return refuse(sc);
}
