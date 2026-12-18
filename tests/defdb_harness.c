/*
 * Run the table-building code of defdb.ko outside the kernel.
 *
 * The module is an ordinary relocatable MIPS object; linked with the stubs
 * below it runs under qemu-user. The program calls init_module() and prints
 * every table entry, so the table of a patched module can be compared with
 * the table of the vendor module. It also checks that the module stayed
 * inside the memory it asked for.
 *
 * Test tool, MIPS and GNU C only (register variables for the system calls).
 *
 *   mips-...-gcc -mno-abicalls -fno-pic -G0 -O1 -ffreestanding -nostdlib \
 *       -static -o defdb_harness defdb_harness.c defdb.ko
 *   qemu-mips-static ./defdb_harness
 */
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long usize;

#define TABLE_ENTRIES 253
#define ARENA_SIZE (64 * 1024)
#define GUARD_SIZE 256
#define GUARD_BYTE 0xA5

int init_module(void);
const char *defdb_str_ret(int index);

/* Word-aligned, as memory from vmalloc() is. */
static u32 arena_words[(ARENA_SIZE + GUARD_SIZE) / 4];
#define arena ((unsigned char *)arena_words)
static usize arena_asked;
static u32 fake_page_flags;

/* The module takes the address of these; they are never used here. */
int _page_cachable_default;

static long sys_call3(long number, long a, long b, long c)
{
    register long v0 __asm__("$2") = number;
    register long a0 __asm__("$4") = a;
    register long a1 __asm__("$5") = b;
    register long a2 __asm__("$6") = c;
    register long a3 __asm__("$7");
    __asm__ volatile("syscall"
                     : "+r"(v0), "=r"(a3)
                     : "r"(a0), "r"(a1), "r"(a2)
                     : "$1", "$3", "$8", "$9", "$10", "$11", "$12", "$13", "$14", "$15", "$24",
                       "$25", "hi", "lo", "memory");
    (void)a3;
    return v0;
}

void *memset(void *dst, int value, usize len)
{
    unsigned char *p = (unsigned char *)dst;
    while (len-- > 0) {
        *p++ = (unsigned char)value;
    }
    return dst;
}

void *memcpy(void *dst, const void *src, usize len)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (len-- > 0) {
        *d++ = *s++;
    }
    return dst;
}

usize strlen(const char *text)
{
    usize len = 0;
    while (text[len] != '\0') {
        len++;
    }
    return len;
}

int printk(const char *format, ...)
{
    (void)format;
    return 0;
}

void *vmalloc(usize size)
{
    if (arena_asked != 0 || size == 0 || size > ARENA_SIZE) {
        return 0;
    }
    arena_asked = size;
    memset(arena + size, GUARD_BYTE, GUARD_SIZE);
    return arena;
}

void *vmalloc_to_page(const void *addr)
{
    (void)addr;
    return &fake_page_flags;
}

unsigned long vmalloc_to_pfn(const void *addr)
{
    (void)addr;
    return 0;
}

int remap_pfn_range(void *vma, unsigned long addr, unsigned long pfn, unsigned long size, u32 prot)
{
    (void)vma; (void)addr; (void)pfn; (void)size; (void)prot;
    return 0;
}

int __register_chrdev(unsigned int major, unsigned int base, unsigned int count, const char *name,
                      const void *fops)
{
    (void)major; (void)base; (void)count; (void)name; (void)fops;
    return 0;
}

void __unregister_chrdev(unsigned int major, unsigned int base, unsigned int count,
                         const char *name)
{
    (void)major; (void)base; (void)count; (void)name;
}

static char out_buf[512];
static usize out_len;

static void out_flush(void)
{
    sys_call3(4004, 1, (long)out_buf, (long)out_len);
    out_len = 0;
}

static void out_char(char c)
{
    if (out_len == sizeof out_buf) {
        out_flush();
    }
    out_buf[out_len++] = c;
}

static void out_text(const char *text)
{
    while (*text != '\0') {
        out_char(*text++);
    }
}

static void out_number(u32 value)
{
    char digits[12];
    int n = 0;
    do {
        digits[n++] = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0);
    while (n > 0) {
        out_char(digits[--n]);
    }
}

static u32 read_u16(const unsigned char *p)
{
    return ((u32)p[0] << 8) | p[1];
}

static u32 read_u32(const unsigned char *p)
{
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}

static int run(void)
{
    u32 used = 4 + TABLE_ENTRIES * 8;
    u32 unaligned_numbers = 0;
    int index;
    usize i;

    if (init_module() != 0) {
        out_text("init_module failed\n");
        return 1;
    }
    for (index = 0; index < TABLE_ENTRIES; index++) {
        const unsigned char *entry = arena + 4 + (usize)index * 8;
        u32 type = read_u16(entry);
        u32 len = read_u16(entry + 2);
        u32 offset = read_u32(entry + 4);

        out_number((u32)index);
        if (len == 0 && offset == 0) {
            out_text(" unset\n");
            continue;
        }
        if (offset + len > used) {
            used = offset + len;
        }
        if (type == 2) {
            const char *text = defdb_str_ret(index);
            out_text(" str len=");
            out_number(len);
            out_text(" \"");
            if (strlen(text) + 1 != len || (const unsigned char *)text != arena + offset) {
                out_text("<<INCONSISTENT>>");
            }
            out_text(text);
            out_text("\"\n");
        } else {
            /* Numbers sit at unaligned offsets: the kernel emulates the
             * unaligned load in defdb_val_ret(), qemu-user does not. */
            out_text(type == 1 ? " val " : " int ");
            out_number(len == 4 ? read_u32(arena + offset) : 0xFFFFFFFFu);
            if (type == 0) {
                /* The module stores this kind with a plain word store. */
                out_text(" at offset ");
                out_number(offset);
            }
            out_text("\n");
            if (offset % 4 != 0) {
                unaligned_numbers++;
            }
        }
    }
    out_text("asked ");
    out_number((u32)arena_asked);
    out_text(" used ");
    out_number(used);
    out_text(" header ");
    out_number(read_u32(arena));
    out_text(" unaligned numbers ");
    out_number(unaligned_numbers);
    out_text("\n");
    if (used > arena_asked) {
        out_text("OVERFLOW\n");
        return 1;
    }
    for (i = 0; i < GUARD_SIZE; i++) {
        if (arena[arena_asked + i] != GUARD_BYTE) {
            out_text("GUARD DAMAGED\n");
            return 1;
        }
    }
    out_text("OK\n");
    return 0;
}

void __start(void)
{
    int status = run();
    out_flush();
    sys_call3(4001, status, 0, 0);
    for (;;) {
    }
}
