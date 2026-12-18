/*
 * phyrd - read PHY state on the switch through the Realtek SDK socket
 * options (kernel module rtdrv.ko). Runs as root on the unit. The commands
 * d, m, w, r and p only read; S and M change the PHY until the switch software
 * sets the port again or the unit restarts, R changes a SoC register until
 * the unit restarts.
 *
 *   phyrd d PORT [PORT...]         summary and standard registers of a port
 *   phyrd m PORT MMD REG [COUNT]   MMD registers (clause 45)
 *   phyrd w PORT SECONDS           poll the negotiation registers, print changes
 *   phyrd S PORT ROLE              master/slave: 0 automatic, 1 slave, 2 master
 *   phyrd M PORT MMD REG VALUE     write one MMD register
 *   phyrd r ADDRESS [COUNT]        32-bit SoC registers by physical address,
 *                                  read through /dev/mem (switch core:
 *                                  0x1b000000)
 *   phyrd p ADDRESS COUNT [USEC]   read one SoC register COUNT times, USEC
 *                                  apart, and count each value seen
 *   phyrd R ADDRESS MASK VALUE     set the bits of MASK in one SoC register
 *                                  to those of VALUE, the others stay
 *
 * PORT is the SDK port number: te1..te8 = 0 8 16 20 24 25 26 27.
 *
 * The option numbers and structure offsets were read from the vendor's
 * rtdrv.ko of firmware 3.5.0.10: every request is an 18-byte header followed
 * by the SDK structure, the SDK result code comes back at offset 8.
 */
#include <sys/socket.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#define HEADER_LEN 18
#define RESULT_OFFSET 8
#define STRUCT_MAX 44

#define OPT_SPEED_DUPLEX   0x727e9
#define OPT_ABILITY_LOCAL  0x727ec
#define OPT_ABILITY        0x727ed
#define OPT_MASTER_SLAVE   0x727ef
#define OPT_MMD_REG        0x727f3
#define OPT_ABILITY_PEER   0x72819

/* Set requests have their own numbering. */
#define OPT_SET_MASTER_SLAVE 0x727eb
#define OPT_SET_MMD_REG      0x727ef

static void put_text(const char *text)
{
    (void)write(1, text, strlen(text));
}

static void put_hex(unsigned long value, int digits)
{
    char text[9];
    int i;

    for (i = digits - 1; i >= 0; i--) {
        text[i] = "0123456789abcdef"[value & 15];
        value >>= 4;
    }
    text[digits] = '\0';
    put_text(text);
}

static void put_dec(unsigned long value)
{
    char text[12];
    int i = 11;

    text[i] = '\0';
    do {
        text[--i] = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0);
    put_text(text + i);
}

static unsigned long word_at(const unsigned char *bytes)
{
    return ((unsigned long)bytes[0] << 24) | ((unsigned long)bytes[1] << 16) |
           ((unsigned long)bytes[2] << 8) | (unsigned long)bytes[3];
}

static void word_to(unsigned char *bytes, unsigned long value)
{
    bytes[0] = (unsigned char)(value >> 24);
    bytes[1] = (unsigned char)(value >> 16);
    bytes[2] = (unsigned char)(value >> 8);
    bytes[3] = (unsigned char)value;
}

/* sdk_struct holds STRUCT_MAX bytes: sent as given, replaced by the answer.
 * Returns the SDK result code, or -1 when the system call itself failed. */
static long sdk_get(int sock, int option, unsigned char *sdk_struct, size_t struct_len)
{
    unsigned char request[HEADER_LEN + STRUCT_MAX];
    socklen_t request_len = (socklen_t)(HEADER_LEN + struct_len);

    memset(request, 0, sizeof(request));
    memcpy(request + HEADER_LEN, sdk_struct, struct_len);
    if (getsockopt(sock, IPPROTO_IP, option, request, &request_len) != 0) {
        return -1;
    }
    memcpy(sdk_struct, request + HEADER_LEN, struct_len);
    return (long)word_at(request + RESULT_OFFSET);
}

static long sdk_set(int sock, int option, const unsigned char *sdk_struct, size_t struct_len)
{
    unsigned char request[HEADER_LEN + STRUCT_MAX];

    memset(request, 0, sizeof(request));
    word_to(request + RESULT_OFFSET, 0xffffffffUL);
    memcpy(request + HEADER_LEN, sdk_struct, struct_len);
    if (setsockopt(sock, IPPROTO_IP, option, request, (socklen_t)(HEADER_LEN + struct_len)) != 0) {
        return -1;
    }
    return (long)word_at(request + RESULT_OFFSET);
}

static void show_result(const char *label, long result)
{
    put_text(label);
    put_text(" result=");
    put_hex((unsigned long)result, 8);
    put_text("\n");
}

static long mmd_read(int sock, unsigned long port, unsigned long mmd, unsigned long reg,
                     unsigned long *value)
{
    unsigned char s[STRUCT_MAX];
    long result;

    memset(s, 0, sizeof(s));
    word_to(s + 4, port);
    word_to(s + 32, mmd);
    word_to(s + 36, reg);
    result = sdk_get(sock, OPT_MMD_REG, s, 44);
    *value = word_at(s + 40);
    return result;
}

static void show_mmd(int sock, unsigned long port, unsigned long mmd, unsigned long reg)
{
    unsigned long value = 0;
    long result = mmd_read(sock, port, mmd, reg, &value);

    put_dec(mmd);
    put_text(".");
    put_hex(reg, 4);
    put_text("=");
    if (result == 0) {
        put_hex(value, 4);
    } else {
        put_text("err");
        put_hex((unsigned long)result, 4);
    }
    put_text(" ");
}

/* Two words after unit and port, as the SDK returns them. */
static void show_pair(int sock, const char *label, int option, unsigned long port, size_t len)
{
    unsigned char s[STRUCT_MAX];
    long result;

    memset(s, 0, sizeof(s));
    word_to(s + 4, port);
    result = sdk_get(sock, option, s, len);
    put_text(label);
    put_text("=");
    if (result != 0) {
        put_text("err");
        put_hex((unsigned long)result, 4);
    } else {
        put_hex(word_at(s + 8), 8);
        if (len > 12) {
            put_text(",");
            put_hex(word_at(s + 12), 8);
        }
    }
    put_text(" ");
}

static void dump_port(int sock, unsigned long port)
{
    static const unsigned short pma[] = { 0x0000, 0x0001, 0x0081, 0x0082, 0x0083, 0x0085, 0x0086,
                                          0x0087, 0x0088, 0x0089, 0x008a, 0x008b, 0x008c, 0x0093 };
    static const unsigned short pcs[] = { 0x0000, 0x0001, 0x0020, 0x0021 };
    static const unsigned short an[] = { 0x0000, 0x0001, 0x0010, 0x0013, 0x0020, 0x0021, 0x003c,
                                         0x003d, 0x003e, 0x003f, 0x0040, 0x0041 };
    size_t i;

    put_text("port ");
    put_dec(port);
    put_text(": ");
    show_pair(sock, "speed,duplex", OPT_SPEED_DUPLEX, port, 16);
    show_pair(sock, "master_cfg,actual", OPT_MASTER_SLAVE, port, 16);
    show_pair(sock, "abil", OPT_ABILITY, port, 12);
    show_pair(sock, "abil_local", OPT_ABILITY_LOCAL, port, 12);
    show_pair(sock, "abil_peer", OPT_ABILITY_PEER, port, 12);
    put_text("\n  ");
    for (i = 0; i < sizeof(pma) / sizeof(pma[0]); i++) {
        show_mmd(sock, port, 1, pma[i]);
    }
    put_text("\n  ");
    for (i = 0; i < sizeof(pcs) / sizeof(pcs[0]); i++) {
        show_mmd(sock, port, 3, pcs[i]);
    }
    put_text("\n  ");
    for (i = 0; i < sizeof(an) / sizeof(an[0]); i++) {
        show_mmd(sock, port, 7, an[i]);
    }
    put_text("\n");
}

static unsigned long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long)ts.tv_sec * 1000UL + (unsigned long)ts.tv_nsec / 1000000UL;
}

/* Registers that do not latch, so polling does not hide events from the
 * switch software: vendor status, local and partner advertisement, PMA and
 * PCS state. */
static void watch_port(int sock, unsigned long port, unsigned long seconds)
{
    static const unsigned char mmd[] = { 31, 7, 7, 7, 1, 1, 3, 31, 31 };
    static const unsigned short reg[] = { 0xa434, 0x0020, 0x0021, 0x0013, 0x0081,
                                          0x0083, 0x0020, 0xa414, 0xa442 };
    static const char *const name[] = { "physr", "adv", "lp", "lpbase", "pma81",
                                        "pbo", "pcs20", "gbsr", "a442" };
    unsigned long last[sizeof(reg) / sizeof(reg[0])];
    unsigned long start = now_ms();
    unsigned long value;
    struct timespec pause_time;
    size_t i;
    int first = 1;
    int changed;

    pause_time.tv_sec = 0;
    pause_time.tv_nsec = 5000000L;
    memset(last, 0, sizeof(last));
    while (now_ms() - start < seconds * 1000UL) {
        unsigned long current[sizeof(reg) / sizeof(reg[0])];

        changed = first;
        for (i = 0; i < sizeof(reg) / sizeof(reg[0]); i++) {
            value = 0xffffffffUL;
            (void)mmd_read(sock, port, mmd[i], reg[i], &value);
            current[i] = value;
            if (value != last[i]) {
                changed = 1;
            }
        }
        if (changed) {
            put_text("t=");
            put_dec(now_ms() - start);
            for (i = 0; i < sizeof(reg) / sizeof(reg[0]); i++) {
                put_text(" ");
                put_text(name[i]);
                put_text("=");
                put_hex(current[i], 4);
                last[i] = current[i];
            }
            put_text("\n");
            first = 0;
        }
        nanosleep(&pause_time, NULL);
    }
}

/* Reads one word of physical memory many times and counts its values. */
static int poll_soc(unsigned long address, unsigned long count, unsigned long usec)
{
    enum { VALUES = 12 };
    const unsigned long page = 4096UL;
    unsigned long offset = address & (page - 1UL);
    const volatile unsigned int *word;
    unsigned int seen[VALUES];
    unsigned long times[VALUES];
    unsigned long other = 0UL;
    struct timespec pause_time;
    int used = 0;
    void *map;
    int fd;
    int i;

    if ((address & 3UL) != 0UL) {
        put_text("address must be a multiple of 4\n");
        return 2;
    }
    fd = open("/dev/mem", O_RDONLY | O_SYNC);
    if (fd < 0) {
        put_text("open /dev/mem failed\n");
        return 1;
    }
    map = mmap(NULL, page, PROT_READ, MAP_SHARED, fd, (off_t)(address - offset));
    if (map == MAP_FAILED) {
        put_text("mmap failed\n");
        (void)close(fd);
        return 1;
    }
    word = (const volatile unsigned int *)map + offset / 4UL;
    pause_time.tv_sec = (time_t)(usec / 1000000UL);
    pause_time.tv_nsec = (long)(usec % 1000000UL) * 1000L;
    while (count-- > 0UL) {
        unsigned int value = *word;

        for (i = 0; i < used && seen[i] != value; i++) {
        }
        if (i < used) {
            times[i]++;
        } else if (used < VALUES) {
            seen[used] = value;
            times[used] = 1UL;
            used++;
        } else {
            other++;
        }
        if (usec != 0UL) {
            nanosleep(&pause_time, NULL);
        }
    }
    for (i = 0; i < used; i++) {
        put_hex(seen[i], 8);
        put_text(" x");
        put_dec(times[i]);
        put_text("\n");
    }
    if (other != 0UL) {
        put_text("other values x");
        put_dec(other);
        put_text("\n");
    }
    (void)munmap(map, page);
    (void)close(fd);
    return 0;
}

/* Changes the masked bits of one word of physical memory. */
static int change_soc(unsigned long address, unsigned long mask, unsigned long value)
{
    const unsigned long page = 4096UL;
    unsigned long offset = address & (page - 1UL);
    volatile unsigned int *word;
    unsigned int before;
    void *map;
    int fd;

    if ((address & 3UL) != 0UL) {
        put_text("address must be a multiple of 4\n");
        return 2;
    }
    fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) {
        put_text("open /dev/mem failed\n");
        return 1;
    }
    map = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)(address - offset));
    if (map == MAP_FAILED) {
        put_text("mmap failed\n");
        (void)close(fd);
        return 1;
    }
    word = (volatile unsigned int *)map + offset / 4UL;
    before = *word;
    *word = (before & ~(unsigned int)mask) | ((unsigned int)value & (unsigned int)mask);
    put_hex(address, 8);
    put_text(": ");
    put_hex(before, 8);
    put_text(" -> ");
    put_hex(*word, 8);
    put_text("\n");
    (void)munmap(map, page);
    (void)close(fd);
    return 0;
}

/* Words of one page of physical memory, mapped for reading only. */
static int read_soc(unsigned long address, unsigned long count)
{
    const unsigned long page = 4096UL;
    unsigned long offset = address & (page - 1UL);
    const volatile unsigned int *words;
    void *map;
    int fd;

    if ((address & 3UL) != 0UL || count == 0UL || offset + count * 4UL > page) {
        put_text("address must be a multiple of 4, the words must lie in one page\n");
        return 2;
    }
    fd = open("/dev/mem", O_RDONLY | O_SYNC);
    if (fd < 0) {
        put_text("open /dev/mem failed\n");
        return 1;
    }
    map = mmap(NULL, page, PROT_READ, MAP_SHARED, fd, (off_t)(address - offset));
    if (map == MAP_FAILED) {
        put_text("mmap failed\n");
        (void)close(fd);
        return 1;
    }
    words = (const volatile unsigned int *)map;
    while (count-- > 0UL) {
        put_hex(address, 8);
        put_text("=");
        put_hex(words[offset / 4UL], 8);
        put_text(count > 0UL ? " " : "\n");
        offset += 4UL;
        address += 4UL;
    }
    (void)munmap(map, page);
    (void)close(fd);
    return 0;
}

int main(int argc, char **argv)
{
    int sock;
    int i;

    if (argc >= 4 && argv[1][0] == 'p') {
        return poll_soc(strtoul(argv[2], NULL, 0), strtoul(argv[3], NULL, 0),
                        argc > 4 ? strtoul(argv[4], NULL, 0) : 0UL);
    }
    if (argc == 5 && argv[1][0] == 'R') {
        return change_soc(strtoul(argv[2], NULL, 0), strtoul(argv[3], NULL, 0),
                          strtoul(argv[4], NULL, 0));
    }
    if (argc >= 3 && argv[1][0] == 'r') {
        return read_soc(strtoul(argv[2], NULL, 0), argc > 3 ? strtoul(argv[3], NULL, 0) : 1UL);
    }
    if (argc < 3 || strchr("dmwSM", argv[1][0]) == NULL || (argv[1][0] == 'm' && argc < 5) ||
        (argv[1][0] == 'w' && argc < 4) || (argv[1][0] == 'S' && argc != 4) ||
        (argv[1][0] == 'M' && argc != 6)) {
        put_text("usage: phyrd d PORT [PORT...] | phyrd m PORT MMD REG [COUNT] | phyrd w PORT SECONDS\n");
        return 2;
    }
    sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (sock < 0) {
        put_text("socket failed\n");
        return 1;
    }
    if (argv[1][0] == 'd') {
        for (i = 2; i < argc; i++) {
            dump_port(sock, strtoul(argv[i], NULL, 0));
        }
    } else if (argv[1][0] == 'w') {
        watch_port(sock, strtoul(argv[2], NULL, 0), strtoul(argv[3], NULL, 0));
    } else if (argv[1][0] == 'S') {
        unsigned char st[STRUCT_MAX];

        memset(st, 0, sizeof(st));
        word_to(st + 4, strtoul(argv[2], NULL, 0));
        word_to(st + 8, strtoul(argv[3], NULL, 0));
        show_result("master/slave", sdk_set(sock, OPT_SET_MASTER_SLAVE, st, 16));
    } else if (argv[1][0] == 'M') {
        unsigned char st[STRUCT_MAX];

        memset(st, 0, sizeof(st));
        word_to(st + 4, strtoul(argv[2], NULL, 0));
        word_to(st + 32, strtoul(argv[3], NULL, 0));
        word_to(st + 36, strtoul(argv[4], NULL, 0));
        word_to(st + 40, strtoul(argv[5], NULL, 0));
        show_result("mmd write", sdk_set(sock, OPT_SET_MMD_REG, st, 44));
    } else {
        unsigned long port = strtoul(argv[2], NULL, 0);
        unsigned long mmd = strtoul(argv[3], NULL, 0);
        unsigned long reg = strtoul(argv[4], NULL, 0);
        unsigned long count = argc > 5 ? strtoul(argv[5], NULL, 0) : 1;
        unsigned long n;

        for (n = 0; n < count; n++) {
            show_mmd(sock, port, mmd, reg + n);
            if ((n & 7) == 7) {
                put_text("\n");
            }
        }
        put_text("\n");
    }
    close(sock);
    return 0;
}
