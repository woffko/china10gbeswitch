/*
 * swguard - request filter and boot helper for the stock firmware of the
 * GS9303-8 switch (Realtek turnkey 3.5.0.10, web server boa/Hydra).
 *
 * One static binary, its role selected by the way it is called:
 *
 *   get.cgi, set.cgi, login.cgi, httpupload.cgi, httprestorecfg.cgi,
 *   httpuploadbakcfg.cgi, httpuploadruncfg.cgi
 *       Installed in place of the stock CGI programs. Checks the request and
 *       then runs the stock program of the same name from REAL_CGI_DIR.
 *   swguard boot
 *       Run once from /etc/rc before the vendor daemons start.
 *   swguard phy
 *       Run in the background from /etc/rc once the vendor software has
 *       started: puts the stored PHY options into the PHYs.
 *   swguard phy-status
 *       Prints what "get.cgi?cmd=swg_phy" answers; for the console.
 *   (internal) a detached child that removes download links from /webtmp.
 *
 * What the filter adds to the stock programs:
 *   - no control characters in any parameter (the stock login program splits
 *     its hand-over file by lines), strict percent decoding, bounded
 *     parameter counts (the stock tables are fixed arrays);
 *   - host and file name parameters limited to a safe alphabet, other
 *     non-secret parameters free of shell metacharacters (several stock
 *     handlers build shell command lines from them);
 *   - a secret session cookie bound to the stock session, which is keyed by
 *     client address and browser family only;
 *   - changes accepted by POST only, with a same-origin Origin or Referer;
 *   - only commands that the stock programs have, spelled out in full and
 *     as plain text (the stock dispatcher takes any shortened category name
 *     and crashes on an encoded one);
 *   - read-only accounts cannot change settings;
 *   - download links in /webtmp removed a minute after they appear;
 *   - its own command swg_phy, which the stock programs never see: the
 *     master/slave role and the speeds above 1G of a port (see "PHY
 *     options" below).
 *
 * The code is C89 apart from the POSIX and Linux calls it needs (fork, exec,
 * flock, sysinfo): it is a Linux-only helper. It does not allocate memory.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef ROOT_PREFIX
#define ROOT_PREFIX ""
#endif

#define REAL_CGI_DIR ROOT_PREFIX "/sqfs/home/cgi.real"
#define STATE_DIR ROOT_PREFIX "/var/cg"
#define TMP_DIR ROOT_PREFIX "/tmp"
#define WEBTMP_DIR ROOT_PREFIX "/webtmp"
#define KEY_DIR ROOT_PREFIX "/mnt/ssh"
#define STOCK_TLS_KEY ROOT_PREFIX "/etc/ssl_key.pem"
#define OPENSSL_CNF ROOT_PREFIX "/usr/local/ssl/openssl.cnf"
#define OPENSSL_BIN ROOT_PREFIX "/bin/openssl"
#define SSH_KEYGEN_BIN ROOT_PREFIX "/bin/ssh-keygen"
#define URANDOM_DEV ROOT_PREFIX "/dev/urandom"
#define NULL_DEV ROOT_PREFIX "/dev/null"
#define BOARD_INFO_DEV ROOT_PREFIX "/dev/mtdblock1"

#define LOCK_FILE STATE_DIR "/lock"
#define SWEEP_LOCK_FILE STATE_DIR "/sweep.lock"
#define LOG_FILE STATE_DIR "/guard.log"
#define TLS_KEY_FILE KEY_DIR "/ssl_key.pem"
#define TLS_CERT_FILE KEY_DIR "/ssl_cert.pem"
#define TLS_KEY_NEW KEY_DIR "/ssl_key.pem_new"
#define TLS_CERT_NEW KEY_DIR "/ssl_cert.pem_new"
#define TLS_KEY_PUB STATE_DIR "/tls_key.pub"
#define TLS_CERT_PUB STATE_DIR "/tls_cert.pub"
#define SSH_ECDSA_KEY_FILE KEY_DIR "/ssh_host_ecdsa_key"
#define SSH_ECDSA_KEY_NEW KEY_DIR "/ssh_host_ecdsa_key_new"
#define LOGIN_RSA_KEY_FILE KEY_DIR "/http_rsa_key"
#define PHY_CONF_FILE ROOT_PREFIX "/mnt/swguard_phy.conf"
#define PHY_CONF_NEW ROOT_PREFIX "/mnt/swguard_phy.conf_new"
#define PHY_LOCK_FILE STATE_DIR "/phy.lock"
#define PHY_CMD "swg_phy"
/* A stock command that only checks the session and renews its idle time. */
#define SESSION_PROBE_QUERY "QUERY_STRING=cmd=home_empty"
#define SESSION_PROBE_MARK "\"empty\""
#define SESSION_PROBE_SECONDS 20

/* The stock parser reads at most 0xdc00 - 1 bytes of a POST body. */
#define BODY_CAP 0xdc00
#define CMD_CAP 64
#define NAME_CAP 64
#define ADDR_CAP 64
#define PATH_CAP 256
#define TOKEN_BYTES 16
#define TOKEN_HEX (TOKEN_BYTES * 2)

/* Stock tables hold 10 URL pairs in set.cgi and 8200 request pairs. */
#define SET_QUERY_PAIRS_MAX 8
#define GET_QUERY_PAIRS_MAX 64
#define BODY_PAIRS_MAX 4096

/* A login that the stock programs never started is given up after
 * LOGIN_START_SECONDS, a started one after LOGIN_PENDING_SECONDS. The test
 * build shortens the waiting times. */
#ifndef LOGIN_PENDING_SECONDS
#define LOGIN_PENDING_SECONDS 120L
#endif
#ifndef LOGIN_START_SECONDS
#define LOGIN_START_SECONDS 10L
#endif
#ifndef LINK_LIFETIME_SECONDS
#define LINK_LIFETIME_SECONDS 60L
#endif
#ifndef SWEEP_IDLE_SECONDS
#define SWEEP_IDLE_SECONDS 30L
#endif
#ifndef SWEEP_TOTAL_SECONDS
#define SWEEP_TOTAL_SECONDS 900L
#endif
#define STATE_FILES_MAX 512
/* The stock upload programs wait for this line without noticing the end of
 * their input; it must show up within the first UPLOAD_HEAD_CAP bytes. */
#define UPLOAD_PART_LINE "Content-Type"
#define UPLOAD_LINE_CAP 199
#define UPLOAD_HEAD_CAP 4096
#define LOG_SIZE_MAX 65536L
#define SWEEP_SLOTS 32
#define ADMIN_PRIVILEGE 15
#define CHILD_TIMEOUT_SECONDS 240

#define PHY_PORTS 8
#define PHY_STATUS_CAP 2048
/* Room for the end of the status text after the last port. */
#define PHY_STATUS_TAIL 24
/* How long after start-up the stored PHY options are compared with the
 * registers, how often, and how many times a port is written. */
#ifndef PHY_BOOT_SECONDS
#define PHY_BOOT_SECONDS 150L
#endif
#ifndef PHY_BOOT_STEP_SECONDS
#define PHY_BOOT_STEP_SECONDS 2L
#endif
#define PHY_BOOT_TRIES 3

enum script_kind {
    SCRIPT_UNKNOWN = 0,
    SCRIPT_GET,
    SCRIPT_SET,
    SCRIPT_LOGIN,
    SCRIPT_UPLOAD
};

enum check_status {
    CHECK_OK = 0,
    CHECK_BAD_FORMAT,
    CHECK_BAD_CHAR,
    CHECK_BAD_VALUE,
    CHECK_TOO_MANY
};

enum param_class {
    PARAM_DEFAULT = 0,
    PARAM_SECRET,
    PARAM_HOST,
    PARAM_FILE,
    PARAM_UNREAD
};

enum login_attempt {
    ATTEMPT_NONE = 0,   /* no login in progress, or it was given up */
    ATTEMPT_RUNNING,
    ATTEMPT_ACCEPTED,
    ATTEMPT_REFUSED,
    ATTEMPT_TOO_MANY
};

struct request {
    enum script_kind kind;
    const char *script;       /* base name, one of the names above */
    const char *method;       /* REQUEST_METHOD or "" */
    int is_https;
    int ua_id;                /* stock browser family number, 0 to 5 */
    char addr_raw[ADDR_CAP];  /* REMOTE_ADDR as boa gives it */
    const char *addr;         /* addr_raw without a leading "::ffff:" */
    char cmd[CMD_CAP];        /* "cmd" from the query string, or "" */
    char cookie[TOKEN_HEX + 1];
    int has_cookie;
};

struct guard_state {
    char active[TOKEN_HEX + 1];   /* token of the logged-in browser or "" */
    char pending[TOKEN_HEX + 1];  /* token of a login in progress or "" */
    long pending_at;              /* uptime in seconds when it started */
};

struct pair_scan {
    char cmd[CMD_CAP];
    int cmd_seen;
    char bad_name[NAME_CAP];      /* parameter that failed, for the reply */
};

struct sweep_slot {
    char name[NAME_CAP];
    long first_seen;
    int in_use;
    int seen_now;
};

/* Scratch for one decoded parameter value; a value is never longer than
 * the buffer it came from. */
static unsigned char g_decoded[BODY_CAP];
static char g_body[BODY_CAP];
static char g_phy_json[PHY_STATUS_CAP];

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static int write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static void out_str(const char *text)
{
    (void)write_all(1, text, strlen(text));
}

static const char *path_basename(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash != NULL ? slash + 1 : path;
}

static const char *env_or_empty(const char *name)
{
    const char *value = getenv(name);
    return value != NULL ? value : "";
}

static long uptime_seconds(void)
{
    struct sysinfo info;
    if (sysinfo(&info) != 0) {
        return 0;
    }
    return (long)info.uptime;
}

static int is_alnum_char(int c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int hex_digit_value(int c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int is_token_text(const char *text)
{
    size_t i;
    for (i = 0; i < TOKEN_HEX; i++) {
        if (hex_digit_value((unsigned char)text[i]) < 0) {
            return 0;
        }
    }
    return text[TOKEN_HEX] == '\0';
}

/* Both arguments are TOKEN_HEX characters long. */
static int token_equal(const char *a, const char *b)
{
    unsigned int diff = 0;
    size_t i;
    for (i = 0; i < TOKEN_HEX; i++) {
        diff |= (unsigned int)((unsigned char)a[i] ^ (unsigned char)b[i]);
    }
    return diff == 0;
}

static int name_in_list(const char *name, size_t name_len, const char *const *list)
{
    size_t i;
    for (i = 0; list[i] != NULL; i++) {
        if (strlen(list[i]) == name_len && memcmp(list[i], name, name_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static int has_prefix(const char *text, const char *prefix)
{
    return strncmp(text, prefix, strlen(prefix)) == 0;
}

/* ------------------------------------------------------------------ */
/* commands of the stock programs                                      */
/* ------------------------------------------------------------------ */

/*
 * The stock dispatcher cuts the command at its underscore and takes the
 * first category that begins with the text before it: "sn_XXcommunity" runs
 * the handler of "snmp_community". A rule that names a command would be
 * passed by its other spellings, so only the exact names below are let
 * through. They are the tables of get.cgi and set.cgi of firmware 3.5.0.10
 * in strcmp order; tools/build_hardened.py refuses to build when they
 * differ from the tables inside the programs it packs.
 */
static const char *const STOCK_GET_COMMANDS[] = {
    "aaa_login", "aaa_loginAdd", "aaa_loginAuth", "aaa_loginEdit", "aclMgmt_ace", "aclMgmt_acl",
    "acl_ace", "acl_acl", "acl_binding", "authmgr_macAcct", "authmgr_macAcctAdd",
    "authmgr_macAcctEdit", "authmgr_port", "authmgr_portEdit", "authmgr_prop",
    "authmgr_propEdit", "authmgr_sess", "authmgr_webAcct", "authmgr_webAcctAdd",
    "authmgr_webAcctEdit", "dai_portEdit", "dai_prop", "dai_statistics", "diag_copper",
    "diag_mirror", "diag_mirrorEdit", "diag_optical", "diag_opticalIntf", "diag_ping",
    "diag_pingResult", "diag_pingRunning", "diag_techGenStatus", "diag_traceroute",
    "diag_tracerouteResult", "diag_tracerouteRunning", "dos_port", "dos_portEdit", "dos_prop",
    "ds_option82CID", "ds_option82PortEdit", "ds_option82Prop", "ds_portEdit", "ds_prop",
    "ds_relay", "ds_statistics", "erps_config", "erps_portEdit", "file_bakStatus", "file_cfg",
    "file_dualImg", "file_img", "file_saveStatus", "file_savecfg", "file_upStatus",
    "gvrp_member", "gvrp_portCnt", "gvrp_prop", "gvrp_propEdit", "home_debug", "home_empty",
    "home_login", "home_loginStatus", "home_main", "home_monitor", "ipsg_binding",
    "ipsg_database", "ipsg_portEdit", "ipsg_prop", "l3_v4Arp", "l3_v4ArpAdd", "l3_v4ArpProxy",
    "l3_v4Intf", "l3_v4IntfAdd", "l3_v4IntfEdit", "l3_v4Route", "l3_v4RouteAdd",
    "l3_v4RouteEdit", "l3_v6Addr", "l3_v6AddrAdd", "l3_v6Intf", "l3_v6IntfAdd", "l3_v6IntfEdit",
    "l3_v6Neigh", "l3_v6NeighAdd", "l3_v6Route", "l3_v6RouteAdd", "l3_v6RouteEdit", "lag_lacp",
    "lag_lacpEdit", "lag_mgmt", "lag_mgmtEdit", "lag_port", "lag_portEdit", "lldp_local",
    "lldp_localDetail", "lldp_medPolicy", "lldp_medPolicyAdd", "lldp_medPolicyEdit",
    "lldp_medPort", "lldp_medPortEdit", "lldp_neighbor", "lldp_neighborDetail", "lldp_overload",
    "lldp_overloadDetail", "lldp_port", "lldp_portEdit", "lldp_prop", "lldp_statistic",
    "log_global", "log_remote", "log_remoteAdd", "log_remoteEdit", "log_syslog", "mac_dynamic",
    "mac_filter", "mac_miscStatus", "mac_static", "mcast_genFilter", "mcast_genFilterEdit",
    "mcast_genFwdAll", "mcast_genFwdAllAdd", "mcast_genFwdAllEdit", "mcast_genGroup",
    "mcast_genGroupAdd", "mcast_genGroupEdit", "mcast_genProfile", "mcast_genProfileAdd",
    "mcast_genProfileEdit", "mcast_genProp", "mcast_genRouter", "mcast_genRouterAdd",
    "mcast_genRouterEdit", "mcast_genThrot", "mcast_genThrotEdit", "mcast_igmpProp",
    "mcast_igmpPropEdit", "mcast_igmpQuerier", "mcast_igmpQuerierEdit", "mcast_igmpStat",
    "mcast_mldProp", "mcast_mldPropEdit", "mcast_mldStat", "mcast_mvrGroup",
    "mcast_mvrGroupAdd", "mcast_mvrGroupEdit", "mcast_mvrPort", "mcast_mvrPortEdit",
    "mcast_mvrProp", "panel_info", "panel_layout", "port_bwutilz", "port_cnt", "port_eee",
    "port_eeeEdit", "port_errDisable", "port_errDisableStatus", "port_jumbo", "port_port",
    "port_portEdit", "port_protect", "port_protectEdit", "psecure_mac", "psecure_portEdit",
    "psecure_prop", "qos_mapCos", "qos_mapDscp", "qos_mapIpp", "qos_portEdit", "qos_prop",
    "qos_queue", "qos_rateCtrl", "qos_rateCtrlEdit", "qos_rateEgrQue", "qos_rateEgrQueEdit",
    "radius_srv", "radius_srvAdd", "radius_srvEdit", "rmon_alarm", "rmon_alarmAdd",
    "rmon_alarmEdit", "rmon_event", "rmon_eventAdd", "rmon_eventEdit", "rmon_eventLog",
    "rmon_history", "rmon_historyAdd", "rmon_historyEdit", "rmon_historyLog", "rmon_statistics",
    "rmon_statisticsIntf", "snmp_community", "snmp_communityAdd", "snmp_communityEdit",
    "snmp_engineID", "snmp_engineIDAdd", "snmp_engineIDEdit", "snmp_group", "snmp_groupAdd",
    "snmp_groupEdit", "snmp_notify", "snmp_notifyAdd", "snmp_notifyEdit", "snmp_trapEvent",
    "snmp_user", "snmp_userAdd", "snmp_userEdit", "snmp_view", "snmp_viewAdd", "storm_control",
    "storm_controlEdit", "stp_global", "stp_intf", "stp_intfEdit", "stp_msti", "stp_mstiEdit",
    "stp_mstiIntf", "stp_mstiIntfEdit", "stp_statistics", "stp_statisticsIntf", "sys_acct",
    "sys_acctAdd", "sys_acctEdit", "sys_cpumem", "sys_dns", "sys_dnsHosts", "sys_ip",
    "sys_line", "sys_sysinfo", "sys_sysinfoEdit", "tacplus_srv", "tacplus_srvAdd",
    "tacplus_srvEdit", "time_time", "udld_neighbor", "udld_portEdit", "udld_prop", "vlan_conf",
    "vlan_create", "vlan_membership", "vlan_membershipEdit", "vlan_mgmt", "vlan_port",
    "vlan_portEdit", "vlanmac_binding", "vlanmac_group", "vlanprotocol_binding",
    "vlanprotocol_group", "vlansurveillance_oui", "vlansurveillance_portEdit",
    "vlansurveillance_prop", "vlanvoice_oui", "vlanvoice_portEdit", "vlanvoice_prop"
};

static const char *const STOCK_SET_COMMANDS[] = {
    "aaa_loginAdd", "aaa_loginAuth", "aaa_loginDel", "aaa_loginEdit", "aclMgmt_ace",
    "aclMgmt_aceDel", "aclMgmt_aceEdit", "aclMgmt_acl", "aclMgmt_aclActive",
    "aclMgmt_aclDeactive", "aclMgmt_aclDel", "acl_ace", "acl_aceDel", "acl_acl", "acl_aclDel",
    "acl_binding", "acl_bindingDel", "authmgr_macAcctAdd", "authmgr_macAcctDel",
    "authmgr_macAcctEdit", "authmgr_portEdit", "authmgr_prop", "authmgr_propEdit",
    "authmgr_sessClear", "authmgr_webAcctAdd", "authmgr_webAcctDel", "authmgr_webAcctEdit",
    "dai_portEdit", "dai_prop", "dai_statistics", "diag_copper", "diag_mirrorEdit", "diag_ping",
    "diag_pingAbort", "diag_techGen", "diag_traceroute", "diag_tracerouteAbort", "dos_portEdit",
    "dos_prop", "ds_option82CID", "ds_option82CIDDel", "ds_option82PortEdit", "ds_option82Prop",
    "ds_portEdit", "ds_prop", "ds_relay", "ds_statistics", "erps_config", "erps_portEdit",
    "file_backup", "file_dualImg", "file_savecfg", "file_upgrade", "gvrp_portClr", "gvrp_prop",
    "gvrp_propEdit", "home_debugDel", "home_loginAuth", "home_logout", "home_refresh",
    "home_save", "ipsg_binding", "ipsg_bindingDel", "ipsg_database", "ipsg_portEdit",
    "l3_v4Arp", "l3_v4ArpAdd", "l3_v4ArpDel", "l3_v4ArpEdit", "l3_v4ArpProxy", "l3_v4IntfAdd",
    "l3_v4IntfDel", "l3_v4IntfEdit", "l3_v4RouteAdd", "l3_v4RouteDel", "l3_v4RouteEdit",
    "l3_v6AddrAdd", "l3_v6AddrDel", "l3_v6Intf", "l3_v6IntfAdd", "l3_v6IntfDel",
    "l3_v6IntfEdit", "l3_v6Neigh", "l3_v6NeighAdd", "l3_v6NeighDel", "l3_v6NeighEdit",
    "l3_v6RouteAdd", "l3_v6RouteDel", "l3_v6RouteEdit", "lag_lacp", "lag_lacpEdit", "lag_mgmt",
    "lag_mgmtEdit", "lag_portEdit", "lldp_globalStatisticsClear", "lldp_medPolicy",
    "lldp_medPolicyAdd", "lldp_medPolicyDel", "lldp_medPolicyEdit", "lldp_medPortEdit",
    "lldp_neighborClear", "lldp_portEdit", "lldp_portStatisticsClear", "lldp_prop", "log_clear",
    "log_global", "log_remoteAdd", "log_remoteDel", "log_remoteEdit", "mac_dynamicAging",
    "mac_dynamicToStatic", "mac_filterAdd", "mac_filterDelete", "mac_filterEdit",
    "mac_miscStatus", "mac_staticAdd", "mac_staticDelete", "mac_staticEdit",
    "mcast_genFilterEdit", "mcast_genFwdAllAdd", "mcast_genFwdAllDel", "mcast_genFwdAllEdit",
    "mcast_genGroupAdd", "mcast_genGroupDel", "mcast_genGroupEdit", "mcast_genProfileAdd",
    "mcast_genProfileDel", "mcast_genProfileEdit", "mcast_genProp", "mcast_genRouterAdd",
    "mcast_genRouterEdit", "mcast_genThrotEdit", "mcast_igmpProp", "mcast_igmpPropEdit",
    "mcast_igmpQuerierEdit", "mcast_igmpStatClear", "mcast_mldProp", "mcast_mldPropEdit",
    "mcast_mldStatClear", "mcast_mvrGroupAdd", "mcast_mvrGroupDel", "mcast_mvrGroupEdit",
    "mcast_mvrPortEdit", "mcast_mvrProp", "port_cntClear", "port_eeeEdit", "port_errDisable",
    "port_errDisableStatus", "port_jumbo", "port_portEdit", "port_protectEdit",
    "psecure_macAdd", "psecure_macDel", "psecure_macEdit", "psecure_portEdit", "psecure_prop",
    "qos_mapCos", "qos_mapDscp", "qos_mapIpp", "qos_portEdit", "qos_prop", "qos_queue",
    "qos_rateCtrlEdit", "qos_rateEgrQueEdit", "radius_srv", "radius_srvAdd", "radius_srvDel",
    "radius_srvEdit", "rmon_alarmAdd", "rmon_alarmDel", "rmon_alarmEdit", "rmon_eventAdd",
    "rmon_eventDel", "rmon_eventEdit", "rmon_historyAdd", "rmon_historyDel", "rmon_historyEdit",
    "rmon_statisticsClear", "snmp_communityAdd", "snmp_communityDel", "snmp_communityEdit",
    "snmp_engineID", "snmp_engineIDAdd", "snmp_engineIDDel", "snmp_engineIDEdit",
    "snmp_groupAdd", "snmp_groupDel", "snmp_groupEdit", "snmp_notifyAdd", "snmp_notifyDel",
    "snmp_notifyEdit", "snmp_trapEvent", "snmp_userAdd", "snmp_userDel", "snmp_userEdit",
    "snmp_viewAdd", "snmp_viewDel", "storm_control", "storm_controlEdit", "stp_global",
    "stp_intfEdit", "stp_intfMigrate", "stp_mstiEdit", "stp_mstiIntfEdit",
    "stp_statisticsIntfClear", "sys_acctAdd", "sys_acctDel", "sys_acctEdit", "sys_dns",
    "sys_dnsAdd", "sys_dnsDel", "sys_dnsHosts", "sys_dnsHostsAdd", "sys_dnsHostsDel", "sys_ip",
    "sys_lang", "sys_line", "sys_reboot", "sys_restore", "sys_sysinfo", "tacplus_srv",
    "tacplus_srvAdd", "tacplus_srvDel", "tacplus_srvEdit", "time_time", "udld_portEdit",
    "udld_prop", "vlan_conf", "vlan_create", "vlan_del", "vlan_edit", "vlan_membershipEdit",
    "vlan_mgmt", "vlan_portEdit", "vlanmac_binding", "vlanmac_bindingDel", "vlanmac_group",
    "vlanmac_groupDel", "vlanprotocol_binding", "vlanprotocol_bindingDel", "vlanprotocol_group",
    "vlanprotocol_groupDel", "vlansurveillance_oui", "vlansurveillance_ouiDel",
    "vlansurveillance_portEdit", "vlansurveillance_prop", "vlanvoice_oui", "vlanvoice_ouiDel",
    "vlanvoice_portEdit", "vlanvoice_prop"
};

#define STOCK_GET_COUNT (sizeof STOCK_GET_COMMANDS / sizeof STOCK_GET_COMMANDS[0])
#define STOCK_SET_COUNT (sizeof STOCK_SET_COMMANDS / sizeof STOCK_SET_COMMANDS[0])

/* list is in strcmp order. */
static int cmd_in_table(const char *cmd, const char *const *list, size_t count)
{
    size_t low = 0;
    size_t high = count;

    while (low < high) {
        size_t mid = low + (high - low) / 2;
        int order = strcmp(cmd, list[mid]);
        if (order == 0) {
            return 1;
        }
        if (order < 0) {
            high = mid;
        } else {
            low = mid + 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* replies and log                                                     */
/* ------------------------------------------------------------------ */

/* The stock programs answer with an empty header block and a JSON body. */
static void reply_json(const char *json)
{
    out_str("\n\n");
    out_str(json);
}

static void reply_not_auth(void)
{
    reply_json("{\"logout\":true,\"reason\":\"notAuth\"}");
}

/* field holds only characters accepted as a parameter name, or is "". */
static void reply_error(const char *message, const char *field)
{
    char json[320];
    if (field[0] != '\0') {
        (void)snprintf(json, sizeof json,
                       "{\"status\":\"error\",\"msgType\":\"sys_org\","
                       "\"msg\":\"Firmware guard: %s (field %s)\"}", message, field);
    } else {
        (void)snprintf(json, sizeof json,
                       "{\"status\":\"error\",\"msgType\":\"sys_org\","
                       "\"msg\":\"Firmware guard: %s\"}", message);
    }
    reply_json(json);
}

/* reason_js is a JavaScript expression: the login page evaluates it. */
static void reply_login_status(const char *status, const char *reason_js)
{
    char json[320];
    if (reason_js != NULL) {
        (void)snprintf(json, sizeof json,
                       "{\"data\":{\"status\":\"%s\",\"failReason\":\"%s\"}}", status, reason_js);
    } else {
        (void)snprintf(json, sizeof json, "{\"data\":{\"status\":\"%s\"}}", status);
    }
    reply_json(json);
}

static void guard_log(const struct request *rq, const char *reason)
{
    char line[256];
    struct stat st;
    int fd;
    int len;

    if (stat(LOG_FILE, &st) == 0 && (long)st.st_size > LOG_SIZE_MAX) {
        return;
    }
    fd = open(LOG_FILE, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) {
        return;
    }
    len = snprintf(line, sizeof line, "%ld %s %s %s %s\n", uptime_seconds(),
                   rq->addr[0] != '\0' ? rq->addr : "-", rq->script,
                   rq->cmd[0] != '\0' ? rq->cmd : "-", reason);
    if (len > 0 && (size_t)len < sizeof line) {
        (void)write_all(fd, line, (size_t)len);
    }
    (void)close(fd);
}

/* A command that the stock program does not have: the stock program
 * answers such a request of a logged-in browser with an empty body. */
static void reply_unknown_command(const struct request *rq)
{
    guard_log(rq, "unknown-cmd");
    out_str("\n\n");
}

/* ------------------------------------------------------------------ */
/* parameter checks                                                    */
/* ------------------------------------------------------------------ */

static const char *const SECRET_PARAMS[] = {
    "password", "authPasswd", "privPasswd", "key", "community", "commStr", NULL
};
static const char *const HOST_PARAMS[] = {
    "srvHost", "host", "hostname", "sntp", NULL
};
static const char *const FILE_PARAMS[] = {
    "srcFileName", "dstFileName", "filename", NULL
};
/* The traceroute page posts its output box, several lines long, together
 * with the form. No stock handler looks this name up. */
static const char *const UNREAD_PARAMS[] = {
    "result", NULL
};

static enum param_class classify_param(const char *name, size_t name_len)
{
    if (name_in_list(name, name_len, SECRET_PARAMS)) {
        return PARAM_SECRET;
    }
    if (name_in_list(name, name_len, HOST_PARAMS)) {
        return PARAM_HOST;
    }
    if (name_in_list(name, name_len, FILE_PARAMS)) {
        return PARAM_FILE;
    }
    if (name_in_list(name, name_len, UNREAD_PARAMS)) {
        return PARAM_UNREAD;
    }
    return PARAM_DEFAULT;
}

static int has_control_char(const unsigned char *value, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        if (value[i] < 0x20 || value[i] == 0x7f) {
            return 1;
        }
    }
    return 0;
}

/* value has no control characters. */
static int value_fits_class(enum param_class cls, const unsigned char *value, size_t len)
{
    size_t i;

    if (cls == PARAM_SECRET || cls == PARAM_UNREAD) {
        return 1;
    }
    if (cls == PARAM_DEFAULT) {
        for (i = 0; i < len; i++) {
            if (strchr("`$;|&<>\\'\"", value[i]) != NULL) {
                return 0;
            }
        }
        return 1;
    }
    /* Host and file names can end up as command arguments. */
    if (len > 0 && value[0] == '-') {
        return 0;
    }
    for (i = 0; i < len; i++) {
        int c = value[i];
        if (is_alnum_char(c) || c == '.' || c == '_' || c == '-') {
            continue;
        }
        if (cls == PARAM_HOST && c == ':') {
            continue;
        }
        if (cls == PARAM_FILE && c == '/') {
            continue;
        }
        return 0;
    }
    if (cls == PARAM_FILE) {
        for (i = 0; i + 1 < len; i++) {
            if (value[i] == '.' && value[i + 1] == '.') {
                return 0;
            }
        }
    }
    return 1;
}

/* Strict percent decoding of [src, src + len) into g_decoded.
 * Returns the decoded length, or -1 for a malformed escape. */
static long decode_value(const char *src, size_t len)
{
    size_t in = 0;
    size_t out = 0;

    while (in < len) {
        int c = (unsigned char)src[in];
        if (c == '+') {
            g_decoded[out++] = ' ';
            in++;
        } else if (c == '%') {
            int hi;
            int lo;
            if (len - in < 3) {
                return -1;
            }
            hi = hex_digit_value((unsigned char)src[in + 1]);
            lo = hex_digit_value((unsigned char)src[in + 2]);
            if (hi < 0 || lo < 0) {
                return -1;
            }
            g_decoded[out++] = (unsigned char)(hi * 16 + lo);
            in += 3;
        } else {
            g_decoded[out++] = (unsigned char)c;
            in++;
        }
    }
    return (long)out;
}

static int name_is_valid(const char *name, size_t name_len)
{
    size_t i;
    if (name_len == 0 || name_len >= NAME_CAP) {
        return 0;
    }
    for (i = 0; i < name_len; i++) {
        int c = (unsigned char)name[i];
        if (!is_alnum_char(c) && c != '_' && c != '-' && c != '.' && c != '[' && c != ']') {
            return 0;
        }
    }
    return 1;
}

/*
 * Check "name=value&name=value" text of len bytes, len <= BODY_CAP.
 * Every piece must be a name, '=' and a value: the stock parser misreads
 * anything else. The stock parser does not decode the last value, so the
 * last value must pass both decoded and as written.
 * On failure scan->bad_name names the parameter when one is known.
 */
static enum check_status check_pairs(const char *buf, size_t len, unsigned int max_pairs,
                                     struct pair_scan *scan)
{
    size_t pos = 0;
    unsigned int pairs = 0;

    scan->bad_name[0] = '\0';
    if (has_control_char((const unsigned char *)buf, len)) {
        return CHECK_BAD_CHAR;
    }
    if (len == 0) {
        return CHECK_OK;
    }
    for (;;) {
        size_t end = pos;
        const char *eq;
        const char *value;
        size_t name_len;
        size_t value_len;
        long decoded_len;
        int is_last;
        enum param_class cls;

        while (end < len && buf[end] != '&') {
            end++;
        }
        is_last = (end == len);
        pairs++;
        if (pairs > max_pairs) {
            return CHECK_TOO_MANY;
        }
        eq = (const char *)memchr(buf + pos, '=', end - pos);
        if (eq == NULL) {
            return CHECK_BAD_FORMAT;
        }
        name_len = (size_t)(eq - (buf + pos));
        if (!name_is_valid(buf + pos, name_len)) {
            return CHECK_BAD_FORMAT;
        }
        memcpy(scan->bad_name, buf + pos, name_len);
        scan->bad_name[name_len] = '\0';

        value = eq + 1;
        value_len = (size_t)((buf + end) - value);
        decoded_len = decode_value(value, value_len);
        if (decoded_len < 0) {
            return CHECK_BAD_FORMAT;
        }
        cls = classify_param(buf + pos, name_len);
        if (cls != PARAM_UNREAD && has_control_char(g_decoded, (size_t)decoded_len)) {
            return CHECK_BAD_CHAR;
        }
        if (!value_fits_class(cls, g_decoded, (size_t)decoded_len)) {
            return CHECK_BAD_VALUE;
        }
        if (is_last && !value_fits_class(cls, (const unsigned char *)value, value_len)) {
            return CHECK_BAD_VALUE;
        }
        if (name_len == 3 && memcmp(buf + pos, "cmd", 3) == 0) {
            /* The stock programs read the command as written when it is the
             * last parameter, so an encoded one would name another command
             * to them, or none. */
            if (scan->cmd_seen || (size_t)decoded_len >= CMD_CAP ||
                (size_t)decoded_len != value_len || memcmp(value, g_decoded, value_len) != 0) {
                return CHECK_BAD_FORMAT;
            }
            memcpy(scan->cmd, g_decoded, (size_t)decoded_len);
            scan->cmd[decoded_len] = '\0';
            scan->cmd_seen = 1;
        }
        if (is_last) {
            break;
        }
        pos = end + 1;
    }
    scan->bad_name[0] = '\0';
    return CHECK_OK;
}

/* "category_action", letters and digits on both sides: the stock dispatcher
 * writes through the result of index(cmd, '_') without a check. */
static int cmd_is_well_formed(const char *cmd)
{
    const char *underscore = strchr(cmd, '_');
    const char *p;

    if (underscore == NULL || underscore == cmd || underscore[1] == '\0') {
        return 0;
    }
    for (p = cmd; *p != '\0'; p++) {
        if (p != underscore && !is_alnum_char((unsigned char)*p)) {
            return 0;
        }
    }
    return 1;
}

static const char *check_message(enum check_status status)
{
    switch (status) {
    case CHECK_BAD_CHAR:
        return "control character in the request";
    case CHECK_BAD_VALUE:
        return "character not allowed in this field";
    case CHECK_TOO_MANY:
        return "too many parameters";
    default:
        return "malformed request";
    }
}

/* ------------------------------------------------------------------ */
/* request context                                                     */
/* ------------------------------------------------------------------ */

/* Same order as cgi_util_session_userAgent_get; no header gives 0. */
static int ua_family_id(const char *ua)
{
    if (ua == NULL) {
        return 0;
    }
    if (strstr(ua, "Chrome") != NULL) {
        return 1;
    }
    if (strstr(ua, "Firefox") != NULL) {
        return 2;
    }
    if (strstr(ua, "Safari") != NULL) {
        return 4;
    }
    if (strstr(ua, "MSIE") != NULL || strstr(ua, "Trident") != NULL) {
        return 3;
    }
    return 5;
}

/* Find "name=<TOKEN_HEX hex digits>" in a Cookie header. */
static int parse_cookie(const char *header, const char *name, char *out_token)
{
    size_t name_len = strlen(name);
    const char *p = header;

    while (*p != '\0') {
        const char *end;
        while (*p == ' ' || *p == ';') {
            p++;
        }
        end = p;
        while (*end != '\0' && *end != ';') {
            end++;
        }
        if ((size_t)(end - p) == name_len + 1 + TOKEN_HEX && memcmp(p, name, name_len) == 0 &&
            p[name_len] == '=') {
            memcpy(out_token, p + name_len + 1, TOKEN_HEX);
            out_token[TOKEN_HEX] = '\0';
            if (is_token_text(out_token)) {
                return 1;
            }
        }
        p = end;
    }
    out_token[0] = '\0';
    return 0;
}

static const char *cookie_name(const struct request *rq)
{
    return rq->is_https ? "swsids" : "swsid";
}

static int addr_is_valid(const char *addr)
{
    size_t i;
    if (addr[0] == '\0') {
        return 0;
    }
    for (i = 0; addr[i] != '\0'; i++) {
        int c = (unsigned char)addr[i];
        if (hex_digit_value(c) < 0 && c != ':' && c != '.') {
            return 0;
        }
    }
    return 1;
}

/* Returns 0 when the environment does not describe a usable request. */
static int request_init(struct request *rq, const char *script, enum script_kind kind)
{
    const char *addr = env_or_empty("REMOTE_ADDR");
    const char *access = getenv("ACCESS_TYPE");

    memset(rq, 0, sizeof *rq);
    rq->kind = kind;
    rq->script = script;
    rq->method = env_or_empty("REQUEST_METHOD");
    rq->is_https = (access != NULL && strcmp(access, "https") == 0);
    rq->ua_id = ua_family_id(getenv("HTTP_USER_AGENT"));
    rq->addr = rq->addr_raw;
    if (strlen(addr) >= ADDR_CAP || !addr_is_valid(addr)) {
        return 0;
    }
    strcpy(rq->addr_raw, addr);
    if (has_prefix(rq->addr_raw, "::ffff:")) {
        rq->addr = rq->addr_raw + 7;
    }
    if (rq->addr[0] == '\0') {
        return 0;
    }
    rq->has_cookie = parse_cookie(env_or_empty("HTTP_COOKIE"), cookie_name(rq), rq->cookie);
    return 1;
}

/* Compare the authority of "scheme://authority/..." with the Host header. */
static int url_matches_host(const char *url, const char *scheme, const char *host)
{
    size_t scheme_len = strlen(scheme);
    size_t host_len = strlen(host);
    const char *authority;

    if (strncmp(url, scheme, scheme_len) != 0 || strncmp(url + scheme_len, "://", 3) != 0) {
        return 0;
    }
    authority = url + scheme_len + 3;
    if (strncasecmp(authority, host, host_len) != 0) {
        return 0;
    }
    return authority[host_len] == '\0' || authority[host_len] == '/';
}

/* A change must come from a page of this device: browsers attach Origin to
 * cross-site POSTs, and send a Referer unless told not to. */
static int origin_is_same(const struct request *rq)
{
    const char *host = env_or_empty("HTTP_HOST");
    const char *origin = getenv("HTTP_ORIGIN");
    const char *referer = getenv("HTTP_REFERER");
    const char *scheme = rq->is_https ? "https" : "http";

    if (host[0] == '\0' || strchr(host, '/') != NULL) {
        return 0;
    }
    if (origin != NULL) {
        return url_matches_host(origin, scheme, host);
    }
    if (referer != NULL) {
        return url_matches_host(referer, scheme, host);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* files of the stock session mechanism                                */
/* ------------------------------------------------------------------ */

static const char *proto_name(const struct request *rq)
{
    return rq->is_https ? "https" : "http";
}

static void stock_session_path(const struct request *rq, char *path)
{
    (void)snprintf(path, PATH_CAP, TMP_DIR "/login_%s_%s_%d", proto_name(rq), rq->addr,
                   rq->ua_id);
}

/* The stock login status file is named with the unmodified address. */
static void stock_status_path(const struct request *rq, char *path)
{
    (void)snprintf(path, PATH_CAP, TMP_DIR "/guiAuth_%s_%s_%d", proto_name(rq), rq->addr_raw,
                   rq->ua_id);
}

static void state_path(const struct request *rq, char *path)
{
    (void)snprintf(path, PATH_CAP, STATE_DIR "/s_%s_%s_%d", proto_name(rq), rq->addr, rq->ua_id);
}

/* Read a small text file. Returns the length, or -1 when it cannot be read. */
static long read_small_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY);
    size_t total = 0;

    if (fd < 0) {
        return -1;
    }
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    (void)close(fd);
    buf[total] = '\0';
    return (long)total;
}

/* Privilege of the stock session (first number of its file), or -1. */
static int stock_session_privilege(const struct request *rq)
{
    char path[PATH_CAP];
    char text[64];

    stock_session_path(rq, path);
    if (read_small_file(path, text, sizeof text) <= 0) {
        return -1;
    }
    if (text[0] < '0' || text[0] > '9') {
        return -1;
    }
    return atoi(text);
}

/* Number written by the stock login program to its result file:
 * 0 started, 1 accepted, 2 refused, 3 too many sessions; -1 no file yet. */
static int stock_login_status(const struct request *rq)
{
    char path[PATH_CAP];
    char text[16];

    stock_status_path(rq, path);
    if (read_small_file(path, text, sizeof text) <= 0) {
        return -1;
    }
    if (text[0] < '0' || text[0] > '9') {
        return -1;
    }
    return atoi(text);
}

/* ------------------------------------------------------------------ */
/* guard state                                                         */
/* ------------------------------------------------------------------ */

static int state_lock(void)
{
    int fd;

    (void)mkdir(STATE_DIR, 0700);
    fd = open(LOCK_FILE, O_RDWR | O_CREAT, 0600);
    if (fd < 0) {
        return -1;
    }
    if (flock(fd, LOCK_EX) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static void state_unlock(int fd)
{
    if (fd >= 0) {
        (void)close(fd);
    }
}

/* File format: three lines, "A <token or ->", "P <token or ->", "T <n>". */
static void state_load(const char *path, struct guard_state *st)
{
    char text[160];
    long len;
    char a[TOKEN_HEX + 2];
    char p[TOKEN_HEX + 2];
    long t = 0;

    memset(st, 0, sizeof *st);
    len = read_small_file(path, text, sizeof text);
    if (len <= 0) {
        return;
    }
    a[0] = '\0';
    p[0] = '\0';
    if (sscanf(text, "A %33s\nP %33s\nT %ld", a, p, &t) != 3) {
        return;
    }
    if (is_token_text(a)) {
        strcpy(st->active, a);
    }
    if (is_token_text(p)) {
        strcpy(st->pending, p);
        st->pending_at = t;
    }
}

static int state_store(const char *path, const struct guard_state *st)
{
    char tmp_path[PATH_CAP + 8];
    char text[160];
    int fd;
    int len;

    if (st->active[0] == '\0' && st->pending[0] == '\0') {
        (void)unlink(path);
        return 0;
    }
    (void)snprintf(tmp_path, sizeof tmp_path, "%s.tmp", path);
    len = snprintf(text, sizeof text, "A %s\nP %s\nT %ld\n",
                   st->active[0] != '\0' ? st->active : "-",
                   st->pending[0] != '\0' ? st->pending : "-", st->pending_at);
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return -1;
    }
    if (write_all(fd, text, (size_t)len) != 0) {
        (void)close(fd);
        (void)unlink(tmp_path);
        return -1;
    }
    (void)close(fd);
    if (rename(tmp_path, path) != 0) {
        (void)unlink(tmp_path);
        return -1;
    }
    return 0;
}

static int new_token(char *out_token)
{
    static const char digits[] = "0123456789abcdef";
    unsigned char raw[TOKEN_BYTES];
    size_t got = 0;
    size_t i;
    int fd = open(URANDOM_DEV, O_RDONLY);

    if (fd < 0) {
        return -1;
    }
    while (got < sizeof raw) {
        ssize_t n = read(fd, raw + got, sizeof raw - got);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            (void)close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    (void)close(fd);
    for (i = 0; i < sizeof raw; i++) {
        out_token[i * 2] = digits[raw[i] >> 4];
        out_token[i * 2 + 1] = digits[raw[i] & 15];
    }
    out_token[TOKEN_HEX] = '\0';
    return 0;
}

/*
 * Drop state files that no longer matter: no stock session and no login in
 * progress. Called with the state lock held. Returns the number of state
 * files left. oldest_login, of cap bytes, gets the path of the state file
 * with the oldest login in progress and no stock session, or "".
 */
static int state_prune(long now, char *oldest_login, size_t cap)
{
    DIR *dir = opendir(STATE_DIR);
    struct dirent *entry;
    long oldest_at = 0;
    int kept = 0;

    oldest_login[0] = '\0';
    if (dir == NULL) {
        return 0;
    }
    while ((entry = readdir(dir)) != NULL) {
        char path[PATH_CAP + NAME_MAX + 2];
        char session[PATH_CAP + NAME_MAX + 2];
        struct guard_state st;
        size_t name_len = strlen(entry->d_name);
        int has_session;

        if (!has_prefix(entry->d_name, "s_") ||
            (name_len > 4 && strcmp(entry->d_name + name_len - 4, ".tmp") == 0)) {
            continue;
        }
        (void)snprintf(path, sizeof path, STATE_DIR "/%s", entry->d_name);
        (void)snprintf(session, sizeof session, TMP_DIR "/login_%s", entry->d_name + 2);
        state_load(path, &st);
        has_session = access(session, F_OK) == 0;
        if (st.pending[0] != '\0' &&
            (now < st.pending_at || now - st.pending_at > LOGIN_PENDING_SECONDS)) {
            st.pending[0] = '\0';
        }
        if (st.pending[0] == '\0' && !has_session) {
            (void)unlink(path);
            continue;
        }
        if (!has_session && strlen(path) < cap &&
            (oldest_login[0] == '\0' || st.pending_at < oldest_at)) {
            strcpy(oldest_login, path);
            oldest_at = st.pending_at;
        }
        kept++;
    }
    (void)closedir(dir);
    return kept;
}

/* ------------------------------------------------------------------ */
/* removal of download links                                           */
/* ------------------------------------------------------------------ */

static void sweep_once(struct sweep_slot *slots, long now, int *entries_left)
{
    DIR *dir = opendir(WEBTMP_DIR);
    struct dirent *entry;
    int i;

    *entries_left = 0;
    if (dir == NULL) {
        return;
    }
    for (i = 0; i < SWEEP_SLOTS; i++) {
        slots[i].seen_now = 0;
    }
    while ((entry = readdir(dir)) != NULL) {
        char path[PATH_CAP + NAME_MAX + 2];
        int slot = -1;
        int free_slot = -1;

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        (void)snprintf(path, sizeof path, WEBTMP_DIR "/%s", entry->d_name);
        if (strlen(entry->d_name) >= NAME_CAP) {
            /* No slot can hold the name: remove it at once. */
            (void)unlink(path);
            continue;
        }
        for (i = 0; i < SWEEP_SLOTS; i++) {
            if (slots[i].in_use && strcmp(slots[i].name, entry->d_name) == 0) {
                slot = i;
                break;
            }
            if (!slots[i].in_use && free_slot < 0) {
                free_slot = i;
            }
        }
        if (slot < 0) {
            if (free_slot < 0) {
                (void)unlink(path);
                continue;
            }
            slot = free_slot;
            strcpy(slots[slot].name, entry->d_name);
            slots[slot].first_seen = now;
            slots[slot].in_use = 1;
        }
        slots[slot].seen_now = 1;
        if (now - slots[slot].first_seen >= LINK_LIFETIME_SECONDS) {
            (void)unlink(path);
            slots[slot].in_use = 0;
        } else {
            (*entries_left)++;
        }
    }
    (void)closedir(dir);
    for (i = 0; i < SWEEP_SLOTS; i++) {
        if (slots[i].in_use && !slots[i].seen_now) {
            slots[i].in_use = 0;
        }
    }
}

/* Body of the detached child. One sweeper runs at a time. */
static void sweep_run(void)
{
    static struct sweep_slot slots[SWEEP_SLOTS];
    long start = uptime_seconds();
    long idle_since = start;
    int lock_fd = open(SWEEP_LOCK_FILE, O_RDWR | O_CREAT, 0600);

    if (lock_fd < 0 || flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        return;
    }
    for (;;) {
        long now = uptime_seconds();
        int entries_left;

        sweep_once(slots, now, &entries_left);
        if (entries_left > 0) {
            idle_since = now;
        }
        if (now - idle_since >= SWEEP_IDLE_SECONDS || now - start >= SWEEP_TOTAL_SECONDS) {
            break;
        }
        (void)sleep(2);
    }
    if (uptime_seconds() - start >= SWEEP_TOTAL_SECONDS) {
        /* Time is up: remove whatever is still linked. */
        long late = uptime_seconds() + LINK_LIFETIME_SECONDS + SWEEP_TOTAL_SECONDS;
        int entries_left;
        sweep_once(slots, late, &entries_left);
    }
}

/* Start the sweeper without keeping the web server waiting: the child
 * must not hold the pipe to boa or the request body. */
static void sweep_spawn(void)
{
    pid_t pid = fork();
    int fd;

    if (pid != 0) {
        if (pid > 0) {
            (void)waitpid(pid, NULL, 0);
        }
        return;
    }
    if (fork() != 0) {
        _exit(0);
    }
    (void)setsid();
    for (fd = 0; fd < 64; fd++) {
        (void)close(fd);
    }
    /* Descriptors 0 to 2 must be taken before any other file is opened. */
    if (open(NULL_DEV, O_RDWR) != 0 || dup(0) != 1 || dup(0) != 2) {
        _exit(1);
    }
    sweep_run();
    _exit(0);
}

/* ------------------------------------------------------------------ */
/* running the stock program                                           */
/* ------------------------------------------------------------------ */

static void exec_real(const struct request *rq, char **argv)
{
    char path[PATH_CAP];

    (void)snprintf(path, sizeof path, REAL_CGI_DIR "/%s", rq->script);
    (void)execv(path, argv);
    out_str("Status: 500 Internal Server Error\r\n\r\n");
    _exit(1);
}

/* Give the body back to the stock program. boa hands over a temporary
 * file, which can be rewound, for a body of 4096 bytes or more and a pipe
 * for a shorter one; what was read from a pipe is copied into a new one. */
static int restore_stdin(const char *body, size_t body_len)
{
    int fds[2];
    int flags;

    if (lseek(0, 0, SEEK_SET) == 0) {
        return 0;
    }
    if (pipe(fds) != 0) {
        return -1;
    }
    flags = fcntl(fds[1], F_GETFL);
    if (flags < 0 || fcntl(fds[1], F_SETFL, flags | O_NONBLOCK) != 0 ||
        write_all(fds[1], body, body_len) != 0) {
        (void)close(fds[0]);
        (void)close(fds[1]);
        return -1;
    }
    (void)close(fds[1]);
    if (dup2(fds[0], 0) != 0) {
        (void)close(fds[0]);
        return -1;
    }
    (void)close(fds[0]);
    return 0;
}

/* Returns the body length, or -1 when it does not fit or cannot be read. */
static long read_body(void)
{
    size_t total = 0;

    for (;;) {
        ssize_t n;
        if (total == sizeof g_body) {
            return -1;
        }
        n = read(0, g_body + total, sizeof g_body - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    if (total >= BODY_CAP - 1) {
        return -1;
    }
    return (long)total;
}

/* ------------------------------------------------------------------ */
/* PHY options                                                         */
/* ------------------------------------------------------------------ */

/*
 * The vendor software has no setting for the master/slave role of a
 * 10GBASE-T port and never asks for 5G. Both live in one PHY register,
 * MMD 7 register 32. The vendor code changes only its 10G and 2.5G bits,
 * and only when a port is set. The PHY itself clears speed bits after
 * three failed link attempts at a speed.
 *
 * A port with a stored choice gets its role and its speeds above 1G from
 * PHY_CONF_FILE: after start-up ("swguard phy" from /etc/rc), when the
 * port page saves a choice, and after the stock handler of that page has
 * set a port. Nothing watches the register in between.
 *
 * The port page (src/web/swg_phy.js) stores a choice for every port that
 * is not plain "Auto, role negotiated, all speeds": a fixed speed, which
 * the stock handler sets up with its nearest own setting and which becomes
 * exact through the offer bits kept here (this is how 5G is selected), a
 * reduced set of speeds, or a forced role.
 *
 * The file has one line for every port with a stored choice:
 * "PORT 1 ROLE OFFER\n", four digits, PORT 1 to 8, ROLE as enum phy_role,
 * OFFER a sum of PHY_OFFER_*.
 */

/* Front panel ports te1 to te8 of this board as SDK port numbers. */
static const unsigned char PHY_SDK_PORT[PHY_PORTS] = { 0, 8, 16, 20, 24, 25, 26, 27 };

enum phy_role {
    PHY_ROLE_AUTO = 0,
    PHY_ROLE_SLAVE = 1,
    PHY_ROLE_MASTER = 2
};

#define PHY_OFFER_2G5 1U
#define PHY_OFFER_5G 2U
#define PHY_OFFER_10G 4U
#define PHY_OFFER_ALL 7U

struct phy_port_conf {
    int enabled;         /* 0: the port is left to the vendor software */
    int role;            /* enum phy_role */
    unsigned int offer;  /* PHY_OFFER_* bits */
};

enum phy_apply_result {
    PHY_APPLY_SAME = 0,
    PHY_APPLY_CHANGED,
    PHY_APPLY_FAILED
};

/* Clause 45 registers. */
#define MMD_AN 7UL
#define MMD_VENDOR 31UL
#define REG_AN_CONTROL 0UL
#define REG_AN_LP_BASE 19UL
#define REG_AN_10G_CONTROL 32UL
#define REG_AN_10G_STATUS 33UL
#define REG_VENDOR_STATUS 0xa434UL
#define REG_VENDOR_GIGA_STATUS 0xa414UL
#define MMD_VENDOR1 30UL
#define REG_TEMP 0x1a8UL
#define REG_TEMP_FRACTION 0x1a9UL

/* Readings from this on are taken for a PHY that does not measure. */
#define PHY_TEMP_LIMIT_TENTHS 1500UL

#define AN_ENABLE 0x1000UL
#define AN_RESTART 0x0200UL
#define AN_MS_MANUAL 0x8000UL
#define AN_MS_MASTER 0x4000UL
#define AN_OFFER_10G 0x1000UL
#define AN_OFFER_5G 0x0100UL
#define AN_OFFER_2G5 0x0080UL
#define AN_LP_10G 0x0800UL
#define AN_LP_5G 0x0040UL
#define AN_LP_2G5 0x0020UL

/*
 * The thermal meter of the RTL9303, in the switch core registers
 * (THERMAL_METER_CTRL_2 and THERMAL_METER_RESULT_0 of the vendor's register
 * table). The vendor software leaves it off. Once on it measures all the
 * time; the valid bit is up for about one read in eight, in runs.
 */
#define SOC_CORE_BASE 0x1b000000UL
#define SOC_CORE_SPAN 4096UL
#define SOC_METER_CONTROL 0x68UL
#define SOC_METER_RESULT 0x6cUL
#define SOC_METER_ON 0x00010000UL
#define SOC_METER_VALID 0x01000000UL
#define SOC_METER_DEGREES_SHIFT 16
#define SOC_METER_DEGREES_MASK 0x7fUL
/* Reads of the result that wait for the valid bit: a few milliseconds. */
#define SOC_METER_POLLS 20000

/* The switch core registers, mapped; nothing in the test build. */
struct soc_core {
    void *map;
};

#ifdef PHY_FAKE

/*
 * Test build: register MMD.REG of SDK port PORT is the file
 * ROOT_PREFIX/phyfake/PORT.MMD.REG with a hexadecimal number. A port
 * without files does not answer. Every write is added to
 * ROOT_PREFIX/phyfake/log.
 */
#define PHY_FAKE_DIR ROOT_PREFIX "/phyfake"

static int phy_open(void)
{
    return 0;
}

static void phy_close(int sock)
{
    (void)sock;
}

static int phy_read(int sock, unsigned long port, unsigned long mmd, unsigned long reg,
                    unsigned long *value)
{
    char path[PATH_CAP];
    char text[16];

    (void)sock;
    (void)snprintf(path, sizeof path, PHY_FAKE_DIR "/%lu.%lu.%lx", port, mmd, reg);
    if (read_small_file(path, text, sizeof text) <= 0) {
        return -1;
    }
    *value = strtoul(text, NULL, 16) & 0xffffUL;
    return 0;
}

static int phy_write(int sock, unsigned long port, unsigned long mmd, unsigned long reg,
                     unsigned long value)
{
    char path[PATH_CAP];
    char text[64];
    unsigned long stored;
    int fd;
    int len;

    if (phy_read(sock, port, mmd, reg, &stored) != 0) {
        return -1;
    }
    /* The restart bit clears itself. */
    stored = (mmd == MMD_AN && reg == REG_AN_CONTROL) ? (value & ~AN_RESTART) : value;
    (void)snprintf(path, sizeof path, PHY_FAKE_DIR "/%lu.%lu.%lx", port, mmd, reg);
    fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0) {
        return -1;
    }
    len = snprintf(text, sizeof text, "%04lx\n", stored);
    (void)write_all(fd, text, (size_t)len);
    (void)close(fd);
    fd = open(PHY_FAKE_DIR "/log", O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd >= 0) {
        len = snprintf(text, sizeof text, "%lu %lu.%lx=%04lx\n", port, mmd, reg, value);
        (void)write_all(fd, text, (size_t)len);
        (void)close(fd);
    }
    return 0;
}

/*
 * Switch core register OFFSET is the file ROOT_PREFIX/phyfake/soc.OFFSET
 * with hexadecimal numbers; without the file of the meter control there are
 * no registers. The result register gives its numbers one after another to
 * successive reads and stays at the last. Every write is added to
 * ROOT_PREFIX/phyfake/soc-log.
 */
static int soc_core_open(struct soc_core *core)
{
    core->map = NULL;
    return access(PHY_FAKE_DIR "/soc.68", R_OK) == 0 ? 0 : -1;
}

static void soc_core_close(struct soc_core *core)
{
    (void)core;
}

static unsigned long soc_core_get(const struct soc_core *core, unsigned long offset)
{
    static unsigned long result_reads;
    unsigned long skip = offset == SOC_METER_RESULT ? result_reads++ : 0UL;
    unsigned long value = 0UL;
    char path[PATH_CAP];
    char text[256];
    char *pos = text;

    (void)core;
    (void)snprintf(path, sizeof path, PHY_FAKE_DIR "/soc.%lx", offset);
    if (read_small_file(path, text, sizeof text) <= 0) {
        return 0UL;
    }
    for (;;) {
        char *end;
        unsigned long number = strtoul(pos, &end, 16);

        if (end == pos) {
            return value;
        }
        value = number;
        if (skip-- == 0UL) {
            return value;
        }
        pos = end;
    }
}

static void soc_core_set(const struct soc_core *core, unsigned long offset, unsigned long value)
{
    char path[PATH_CAP];
    char text[64];
    int fd;
    int len;

    (void)core;
    (void)snprintf(path, sizeof path, PHY_FAKE_DIR "/soc.%lx", offset);
    fd = open(path, O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        len = snprintf(text, sizeof text, "%08lx\n", value);
        (void)write_all(fd, text, (size_t)len);
        (void)close(fd);
    }
    fd = open(PHY_FAKE_DIR "/soc-log", O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd >= 0) {
        len = snprintf(text, sizeof text, "%lx=%08lx\n", offset, value);
        (void)write_all(fd, text, (size_t)len);
        (void)close(fd);
    }
}

#else

/*
 * The SDK is reached through socket options that the vendor module
 * rtdrv.ko registers for IPv4 sockets. A request is an 18-byte header and
 * the SDK structure; the SDK result code comes back in the header. The
 * numbers and offsets are those of firmware 3.5.0.10.
 */
#define RTDRV_HEADER_LEN 18
#define RTDRV_RESULT_OFFSET 8
#define RTDRV_MMD_STRUCT_LEN 44
#define RTDRV_MMD_PORT_OFFSET 4
#define RTDRV_MMD_MMD_OFFSET 32
#define RTDRV_MMD_REG_OFFSET 36
#define RTDRV_MMD_DATA_OFFSET 40
#define RTDRV_GET_MMD_REG 0x727f3
#define RTDRV_SET_MMD_REG 0x727ef

static unsigned long word_at(const unsigned char *bytes)
{
    return ((unsigned long)bytes[0] << 24) | ((unsigned long)bytes[1] << 16) |
           ((unsigned long)bytes[2] << 8) | (unsigned long)bytes[3];
}

static void word_to(unsigned char *bytes, unsigned long value)
{
    bytes[0] = (unsigned char)((value >> 24) & 0xffUL);
    bytes[1] = (unsigned char)((value >> 16) & 0xffUL);
    bytes[2] = (unsigned char)((value >> 8) & 0xffUL);
    bytes[3] = (unsigned char)(value & 0xffUL);
}

static int phy_open(void)
{
    return socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
}

static void phy_close(int sock)
{
    if (sock >= 0) {
        (void)close(sock);
    }
}

static void phy_request(unsigned char *request, unsigned long port, unsigned long mmd,
                        unsigned long reg, unsigned long value)
{
    unsigned char *sdk = request + RTDRV_HEADER_LEN;

    memset(request, 0, RTDRV_HEADER_LEN + RTDRV_MMD_STRUCT_LEN);
    word_to(sdk + RTDRV_MMD_PORT_OFFSET, port);
    word_to(sdk + RTDRV_MMD_MMD_OFFSET, mmd);
    word_to(sdk + RTDRV_MMD_REG_OFFSET, reg);
    word_to(sdk + RTDRV_MMD_DATA_OFFSET, value);
}

static int phy_read(int sock, unsigned long port, unsigned long mmd, unsigned long reg,
                    unsigned long *value)
{
    unsigned char request[RTDRV_HEADER_LEN + RTDRV_MMD_STRUCT_LEN];
    socklen_t len = (socklen_t)sizeof request;

    phy_request(request, port, mmd, reg, 0UL);
    if (getsockopt(sock, IPPROTO_IP, RTDRV_GET_MMD_REG, request, &len) != 0 ||
        word_at(request + RTDRV_RESULT_OFFSET) != 0UL) {
        return -1;
    }
    *value = word_at(request + RTDRV_HEADER_LEN + RTDRV_MMD_DATA_OFFSET) & 0xffffUL;
    return 0;
}

static int phy_write(int sock, unsigned long port, unsigned long mmd, unsigned long reg,
                     unsigned long value)
{
    unsigned char request[RTDRV_HEADER_LEN + RTDRV_MMD_STRUCT_LEN];

    phy_request(request, port, mmd, reg, value);
    /* The module writes the result code over this field. */
    word_to(request + RTDRV_RESULT_OFFSET, 0xffffffffUL);
    if (setsockopt(sock, IPPROTO_IP, RTDRV_SET_MMD_REG, request, (socklen_t)sizeof request) != 0 ||
        word_at(request + RTDRV_RESULT_OFFSET) != 0UL) {
        return -1;
    }
    return 0;
}

static int soc_core_open(struct soc_core *core)
{
    int fd = open("/dev/mem", O_RDWR | O_SYNC);

    core->map = MAP_FAILED;
    if (fd >= 0) {
        core->map = mmap(NULL, SOC_CORE_SPAN, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                         (off_t)SOC_CORE_BASE);
        (void)close(fd);
    }
    return core->map == MAP_FAILED ? -1 : 0;
}

static void soc_core_close(struct soc_core *core)
{
    (void)munmap(core->map, SOC_CORE_SPAN);
}

static unsigned long soc_core_get(const struct soc_core *core, unsigned long offset)
{
    const volatile unsigned int *words = (const volatile unsigned int *)core->map;

    return (unsigned long)words[offset / 4UL];
}

static void soc_core_set(const struct soc_core *core, unsigned long offset, unsigned long value)
{
    volatile unsigned int *words = (volatile unsigned int *)core->map;

    words[offset / 4UL] = (unsigned int)value;
}

#endif /* PHY_FAKE */

/*
 * Temperature of the RTL9303 in whole degrees Celsius, or -1 without a
 * reading. A meter that is off is turned on and has no reading yet: its
 * first numbers after that are too low.
 */
static int soc_temp(void)
{
    struct soc_core core;
    unsigned long control;
    unsigned long result = 0UL;
    unsigned long degrees;
    int polls;
    int temp = -1;

    if (soc_core_open(&core) != 0) {
        return -1;
    }
    control = soc_core_get(&core, SOC_METER_CONTROL);
    if ((control & SOC_METER_ON) == 0UL) {
        soc_core_set(&core, SOC_METER_CONTROL, control | SOC_METER_ON);
    } else {
        for (polls = 0; polls < SOC_METER_POLLS && (result & SOC_METER_VALID) == 0UL; polls++) {
            result = soc_core_get(&core, SOC_METER_RESULT);
        }
        degrees = (result >> SOC_METER_DEGREES_SHIFT) & SOC_METER_DEGREES_MASK;
        if ((result & SOC_METER_VALID) != 0UL && degrees != 0UL) {
            temp = (int)degrees;
        }
    }
    soc_core_close(&core);
    return temp;
}

static int phy_lock(void)
{
    int fd;

    (void)mkdir(STATE_DIR, 0700);
    fd = open(PHY_LOCK_FILE, O_RDWR | O_CREAT, 0600);
    if (fd < 0) {
        return -1;
    }
    if (flock(fd, LOCK_EX) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

/* conf has PHY_PORTS entries. A missing file means no stored choice; a line
 * that is not "PORT 1 ROLE OFFER" is passed over, the other lines count. */
static void phy_conf_load(struct phy_port_conf *conf)
{
    char text[PHY_PORTS * 8 * 4];
    long len = read_small_file(PHY_CONF_FILE, text, sizeof text);
    long pos = 0;

    memset(conf, 0, PHY_PORTS * sizeof conf[0]);
    while (pos < len) {
        const char *line = text + pos;
        long line_len = 0;

        while (pos + line_len < len && line[line_len] != '\n') {
            line_len++;
        }
        if (line_len > 0 && line[line_len - 1] == '\r') {
            line_len--;
        }
        if (line_len == 7 && line[0] >= '1' && line[0] < '1' + PHY_PORTS && line[1] == ' ' &&
            line[2] == '1' && line[3] == ' ' && line[4] >= '0' && line[4] <= '2' &&
            line[5] == ' ' && line[6] >= '0' && line[6] <= '7') {
            struct phy_port_conf *pc = &conf[line[0] - '1'];
            pc->enabled = 1;
            pc->role = line[4] - '0';
            pc->offer = (unsigned int)(line[6] - '0');
        }
        while (pos < len && text[pos] != '\n') {
            pos++;
        }
        pos++;
    }
}

static int phy_conf_any(const struct phy_port_conf *conf)
{
    int i;
    for (i = 0; i < PHY_PORTS; i++) {
        if (conf[i].enabled) {
            return 1;
        }
    }
    return 0;
}

/* Returns 0 when the file holds conf, or is gone because no port is left. */
static int phy_conf_store(const struct phy_port_conf *conf)
{
    char text[PHY_PORTS * 8];
    size_t len = 0;
    int i;
    int fd;

    for (i = 0; i < PHY_PORTS; i++) {
        if (!conf[i].enabled) {
            continue;
        }
        text[len++] = (char)('1' + i);
        text[len++] = ' ';
        text[len++] = '1';
        text[len++] = ' ';
        text[len++] = (char)('0' + conf[i].role);
        text[len++] = ' ';
        text[len++] = (char)('0' + (int)(conf[i].offer & PHY_OFFER_ALL));
        text[len++] = '\n';
    }
    if (len == 0) {
        return (unlink(PHY_CONF_FILE) == 0 || errno == ENOENT) ? 0 : -1;
    }
    fd = open(PHY_CONF_NEW, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        return -1;
    }
    if (write_all(fd, text, len) != 0) {
        (void)close(fd);
        (void)unlink(PHY_CONF_NEW);
        return -1;
    }
    (void)close(fd);
    if (rename(PHY_CONF_NEW, PHY_CONF_FILE) != 0) {
        (void)unlink(PHY_CONF_NEW);
        return -1;
    }
    return 0;
}

/* Write the bits under mask of register 7.32 of port index when they differ
 * from bits, then start a new negotiation, which sends the register. */
static enum phy_apply_result phy_set_bits(int sock, int index, unsigned long mask,
                                          unsigned long bits)
{
    unsigned long port = PHY_SDK_PORT[index];
    unsigned long current;
    unsigned long control;

    if (phy_read(sock, port, MMD_AN, REG_AN_10G_CONTROL, &current) != 0) {
        return PHY_APPLY_FAILED;
    }
    if ((current & mask) == bits) {
        return PHY_APPLY_SAME;
    }
    if (phy_write(sock, port, MMD_AN, REG_AN_10G_CONTROL, (current & ~mask) | bits) != 0 ||
        phy_read(sock, port, MMD_AN, REG_AN_CONTROL, &control) != 0) {
        return PHY_APPLY_FAILED;
    }
    if ((control & AN_ENABLE) != 0UL &&
        phy_write(sock, port, MMD_AN, REG_AN_CONTROL, control | AN_RESTART) != 0) {
        return PHY_APPLY_FAILED;
    }
    return PHY_APPLY_CHANGED;
}

static enum phy_apply_result phy_apply_port(int sock, int index, const struct phy_port_conf *pc)
{
    unsigned long mask = AN_MS_MANUAL | AN_OFFER_10G | AN_OFFER_5G | AN_OFFER_2G5;
    unsigned long bits = 0UL;

    /* The master bit means nothing without the manual bit. */
    if (pc->role != PHY_ROLE_AUTO) {
        mask |= AN_MS_MASTER;
        bits |= AN_MS_MANUAL;
        if (pc->role == PHY_ROLE_MASTER) {
            bits |= AN_MS_MASTER;
        }
    }
    if ((pc->offer & PHY_OFFER_10G) != 0U) {
        bits |= AN_OFFER_10G;
    }
    if ((pc->offer & PHY_OFFER_5G) != 0U) {
        bits |= AN_OFFER_5G;
    }
    if ((pc->offer & PHY_OFFER_2G5) != 0U) {
        bits |= AN_OFFER_2G5;
    }
    return phy_set_bits(sock, index, mask, bits);
}

/* A port without a stored choice is put back as the PHY starts up: role
 * negotiated, all three speeds offered. The vendor software sets the 10G
 * and 2.5G bits of such a port from then on and leaves the 5G bit alone. */
static enum phy_apply_result phy_default_port(int sock, int index)
{
    struct phy_port_conf plain;

    plain.enabled = 0;
    plain.role = PHY_ROLE_AUTO;
    plain.offer = PHY_OFFER_ALL;
    return phy_apply_port(sock, index, &plain);
}

/* Apply the stored choices once: of the ports marked in selected, which
 * has PHY_PORTS entries, or of all ports when selected is NULL. */
static void phy_apply_stored(const int *selected)
{
    struct phy_port_conf conf[PHY_PORTS];
    int lock_fd = phy_lock();
    int sock;
    int i;

    if (lock_fd < 0) {
        return;
    }
    phy_conf_load(conf);
    if (phy_conf_any(conf)) {
        sock = phy_open();
        if (sock >= 0) {
            for (i = 0; i < PHY_PORTS; i++) {
                if (conf[i].enabled && (selected == NULL || selected[i])) {
                    (void)phy_apply_port(sock, i, &conf[i]);
                }
            }
            phy_close(sock);
        }
    }
    state_unlock(lock_fd);
}

/* "TE" and a port number at *text; moves *text past it. */
static int phy_list_port(const char **text, int *index)
{
    const char *p = *text;

    if ((p[0] != 'T' && p[0] != 't') || (p[1] != 'E' && p[1] != 'e') || p[2] < '1' ||
        p[2] >= '1' + PHY_PORTS || (p[3] >= '0' && p[3] <= '9')) {
        return 0;
    }
    *index = p[2] - '1';
    *text = p + 3;
    return 1;
}

/*
 * The ports in the port list of the stock port form, "TE1-TE3,TE7", marked
 * in selected, which has PHY_PORTS entries. Returns 0 when the text is
 * anything else, a LAG for one, whose member ports the stock handler sets:
 * the caller then takes every port.
 */
static int phy_ports_of_list(const char *list, int *selected)
{
    const char *p = list;

    memset(selected, 0, PHY_PORTS * sizeof selected[0]);
    for (;;) {
        int first;
        int last;
        int i;

        if (!phy_list_port(&p, &first)) {
            return 0;
        }
        last = first;
        if (*p == '-') {
            p++;
            if (!phy_list_port(&p, &last) || last < first) {
                return 0;
            }
        }
        for (i = first; i <= last; i++) {
            selected[i] = 1;
        }
        if (*p == '\0') {
            return 1;
        }
        if (*p != ',') {
            return 0;
        }
        p++;
    }
}

static int phy_stored_any(void)
{
    struct phy_port_conf conf[PHY_PORTS];

    phy_conf_load(conf);
    return phy_conf_any(conf);
}

static unsigned int phy_offer_of(unsigned long reg, unsigned long bit_10g, unsigned long bit_5g,
                                 unsigned long bit_2g5)
{
    unsigned int offer = 0U;

    if ((reg & bit_10g) != 0UL) {
        offer |= PHY_OFFER_10G;
    }
    if ((reg & bit_5g) != 0UL) {
        offer |= PHY_OFFER_5G;
    }
    if ((reg & bit_2g5) != 0UL) {
        offer |= PHY_OFFER_2G5;
    }
    return offer;
}

/* Link speed in Mbit/s from the vendor status register. */
static unsigned int phy_speed_of(unsigned long status)
{
    switch (status & 0x0630UL) {
    case 0x0200UL:
        return 10000U;
    case 0x0220UL:
        return 5000U;
    case 0x0210UL:
        return 2500U;
    case 0x0020UL:
        return 1000U;
    case 0x0010UL:
        return 100U;
    default:
        return 10U;
    }
}

/*
 * Temperature of a PHY in tenths of a degree Celsius from its two
 * registers, or -1 without a usable reading. The vendor driver joins them
 * into (reg << 3) | (fraction & 7) and its threshold code takes such a
 * number apart as sign (bit 18), whole degrees (bits 17:10) and fraction
 * (bits 9:0). A running PHY is never below zero; a number with the sign
 * bit lies above the limit like any other reading that is none.
 */
static int phy_temp_tenths(unsigned long reg, unsigned long fraction)
{
    unsigned long raw = ((reg & 0xffffUL) << 3) | (fraction & 7UL);
    unsigned long tenths = (raw * 10UL + 512UL) / 1024UL;

    if (tenths == 0UL || tenths >= PHY_TEMP_LIMIT_TENTHS) {
        return -1;
    }
    return (int)tenths;
}

/*
 * Stored choice and present state of every port as JSON, at most cap - 1
 * characters, cap >= PHY_STATUS_CAP. For a port:
 *   en, role, offer  the stored choice (role and offer 0 and 7 without one)
 *   ok               1 when the PHY answered; the fields below need it
 *   link, speed      link state, speed in Mbit/s
 *   master           1 when this side is master of the link
 *   force            role forced in the PHY now, as enum phy_role
 *   adv              speeds above 1G this side offers now, PHY_OFFER_* bits
 *   lp               the same for the link partner
 *   lp1g, lp100      the partner offers 1000M, 100M
 *   temp             temperature of the PHY in tenths of a degree Celsius,
 *                    -1 when it gives none
 * and after the ports soc, the temperature of the RTL9303 as soc_temp
 * gives it.
 */
static void phy_status_json(char *json, size_t cap)
{
    struct phy_port_conf conf[PHY_PORTS];
    size_t len;
    int sock;
    int i;

    phy_conf_load(conf);
    sock = phy_open();
    len = (size_t)snprintf(json, cap, "{\"data\":{\"ports\":[");
    for (i = 0; i < PHY_PORTS; i++) {
        char item[PHY_STATUS_CAP / PHY_PORTS - 8];
        unsigned long port = PHY_SDK_PORT[i];
        unsigned long status = 0UL;
        unsigned long control = 0UL;
        unsigned long partner = 0UL;
        unsigned long partner_base = 0UL;
        unsigned long giga = 0UL;
        unsigned long temp_reg = 0UL;
        unsigned long temp_fraction = 0UL;
        int temp = -1;
        int ok = sock >= 0 && phy_read(sock, port, MMD_VENDOR, REG_VENDOR_STATUS, &status) == 0 &&
                 phy_read(sock, port, MMD_AN, REG_AN_10G_CONTROL, &control) == 0 &&
                 phy_read(sock, port, MMD_AN, REG_AN_10G_STATUS, &partner) == 0 &&
                 phy_read(sock, port, MMD_AN, REG_AN_LP_BASE, &partner_base) == 0 &&
                 phy_read(sock, port, MMD_VENDOR, REG_VENDOR_GIGA_STATUS, &giga) == 0;
        int force = PHY_ROLE_AUTO;
        int item_len;

        if ((control & AN_MS_MANUAL) != 0UL) {
            force = (control & AN_MS_MASTER) != 0UL ? PHY_ROLE_MASTER : PHY_ROLE_SLAVE;
        }
        if (ok && phy_read(sock, port, MMD_VENDOR1, REG_TEMP, &temp_reg) == 0 &&
            phy_read(sock, port, MMD_VENDOR1, REG_TEMP_FRACTION, &temp_fraction) == 0) {
            temp = phy_temp_tenths(temp_reg, temp_fraction);
        }
        item_len = snprintf(
            item, sizeof item,
            "%s{\"en\":%d,\"role\":%d,\"offer\":%u,\"ok\":%d,\"link\":%d,\"speed\":%u,"
            "\"master\":%d,\"force\":%d,\"adv\":%u,\"lp\":%u,\"lp1g\":%d,\"lp100\":%d,"
            "\"temp\":%d}",
            i == 0 ? "" : ",", conf[i].enabled, conf[i].enabled ? conf[i].role : PHY_ROLE_AUTO,
            conf[i].enabled ? conf[i].offer : PHY_OFFER_ALL, ok, (status & 0x0004UL) != 0UL,
            phy_speed_of(status), (status & 0x0800UL) != 0UL, force,
            phy_offer_of(control, AN_OFFER_10G, AN_OFFER_5G, AN_OFFER_2G5),
            phy_offer_of(partner, AN_LP_10G, AN_LP_5G, AN_LP_2G5), (giga & 0x0c00UL) != 0UL,
            (partner_base & 0x0180UL) != 0UL, temp);
        if (item_len > 0 && (size_t)item_len < sizeof item &&
            len + (size_t)item_len + PHY_STATUS_TAIL < cap) {
            memcpy(json + len, item, (size_t)item_len);
            len += (size_t)item_len;
        }
    }
    phy_close(sock);
    (void)snprintf(json + len, PHY_STATUS_TAIL, "],\"soc\":%d}}", soc_temp());
}

/*
 * Decoded value of the first parameter called name in "name=value&..." text
 * that check_pairs accepted. Returns its length, or -1 when the parameter
 * is absent or does not fit into cap - 1 characters.
 */
static long param_value(const char *buf, size_t len, const char *name, char *out, size_t cap)
{
    size_t name_len = strlen(name);
    size_t pos = 0;

    while (pos < len) {
        size_t end = pos;
        while (end < len && buf[end] != '&') {
            end++;
        }
        if (end - pos > name_len && buf[pos + name_len] == '=' &&
            memcmp(buf + pos, name, name_len) == 0) {
            long decoded = decode_value(buf + pos + name_len + 1, end - pos - name_len - 1);
            if (decoded < 0 || (size_t)decoded >= cap) {
                return -1;
            }
            memcpy(out, g_decoded, (size_t)decoded);
            out[decoded] = '\0';
            return decoded;
        }
        pos = end + 1;
    }
    return -1;
}

/* How many parameters of "name=value&..." text are called name. */
static int param_count(const char *buf, size_t len, const char *name)
{
    size_t name_len = strlen(name);
    size_t pos = 0;
    int count = 0;

    while (pos < len) {
        size_t end = pos;
        while (end < len && buf[end] != '&') {
            end++;
        }
        if (end - pos > name_len && buf[pos + name_len] == '=' &&
            memcmp(buf + pos, name, name_len) == 0) {
            count++;
        }
        pos = end + 1;
    }
    return count;
}

/* One digit from low to high, or -1. */
static int param_digit(const char *buf, size_t len, const char *name, int low, int high)
{
    char text[4];

    if (param_value(buf, len, name, text, sizeof text) != 1 || text[0] < '0' + low ||
        text[0] > '0' + high) {
        return -1;
    }
    return text[0] - '0';
}

/*
 * The port page saves the choice for the ports it has selected:
 *   swgPorts   port numbers counted from 0, separated by commas
 *   swgEn      1 keep the choice below, 0 no choice: the port goes back to
 *              a negotiated role with all three speeds offered
 *   swgRole    enum phy_role
 *   swgOffer   PHY_OFFER_* bits
 * The caller has checked the session, the origin and the form text.
 */
static void serve_phy_set(const struct request *rq, const char *form, size_t form_len)
{
    struct phy_port_conf conf[PHY_PORTS];
    struct phy_port_conf wanted;
    char ports[PHY_PORTS * 2 + 1];
    int selected[PHY_PORTS];
    long ports_len = param_value(form, form_len, "swgPorts", ports, sizeof ports);
    int enabled = param_digit(form, form_len, "swgEn", 0, 1);
    int role = param_digit(form, form_len, "swgRole", 0, 2);
    int offer = param_digit(form, form_len, "swgOffer", 0, 7);
    int failed_port = 0;
    int lock_fd;
    int sock;
    long pos;
    int i;

    memset(selected, 0, sizeof selected);
    if (ports_len < 1 || enabled < 0 || role < 0 || offer < 0) {
        guard_log(rq, "phy-form");
        reply_error("malformed request", "");
        return;
    }
    for (pos = 0; pos < ports_len; pos += 2) {
        if (ports[pos] < '0' || ports[pos] >= '0' + PHY_PORTS ||
            (pos + 1 < ports_len && ports[pos + 1] != ',') || pos + 2 == ports_len) {
            guard_log(rq, "phy-form");
            reply_error("malformed request", "swgPorts");
            return;
        }
        selected[ports[pos] - '0'] = 1;
    }
    wanted.enabled = enabled;
    wanted.role = role;
    wanted.offer = (unsigned int)offer;

    lock_fd = phy_lock();
    if (lock_fd < 0) {
        reply_error("internal error", "");
        return;
    }
    phy_conf_load(conf);
    sock = phy_open();
    for (i = 0; i < PHY_PORTS; i++) {
        enum phy_apply_result result;
        if (!selected[i]) {
            continue;
        }
        if (sock < 0) {
            result = PHY_APPLY_FAILED;
        } else if (enabled) {
            result = phy_apply_port(sock, i, &wanted);
        } else {
            result = phy_default_port(sock, i);
        }
        if (result == PHY_APPLY_FAILED && failed_port == 0) {
            failed_port = i + 1;
        }
        conf[i] = wanted;
    }
    phy_close(sock);
    if (phy_conf_store(conf) != 0) {
        state_unlock(lock_fd);
        guard_log(rq, "phy-store");
        reply_error("the PHY options could not be saved", "");
        return;
    }
    state_unlock(lock_fd);
    if (failed_port != 0) {
        char message[96];
        (void)snprintf(message, sizeof message,
                       "PHY options saved, but the PHY of port %d did not take them", failed_port);
        guard_log(rq, "phy-apply");
        reply_error(message, "");
        return;
    }
    reply_json("{\"status\":\"ok\",\"msgType\":\"sys_org\",\"msg\":\"PHY options saved.\"}");
}

static void serve_phy_get(void)
{
    phy_status_json(g_phy_json, sizeof g_phy_json);
    reply_json(g_phy_json);
}

/*
 * Start-up. The PHYs begin to negotiate long before the vendor software
 * has set the ports, and a port that cannot link in its default role has
 * lost speed bits by then. So the stored choices are compared with the
 * registers for a while and written when they differ, at most
 * PHY_BOOT_TRIES times for a port: a link that fails with the stored
 * choice as well must not be restarted for ever.
 *
 * Before that the thermal meter of the RTL9303 is turned on.
 */
static int phy_boot_main(void)
{
    struct phy_port_conf conf[PHY_PORTS];
    int tries[PHY_PORTS];
    long waited;
    int i;

    (void)soc_temp();
    memset(tries, 0, sizeof tries);
    for (waited = 0; waited <= PHY_BOOT_SECONDS; waited += PHY_BOOT_STEP_SECONDS) {
        int lock_fd = phy_lock();
        int sock;

        if (lock_fd < 0) {
            (void)sleep((unsigned int)PHY_BOOT_STEP_SECONDS);
            continue;
        }
        phy_conf_load(conf);
        if (!phy_conf_any(conf)) {
            state_unlock(lock_fd);
            return 0;
        }
        sock = phy_open();
        for (i = 0; sock >= 0 && i < PHY_PORTS; i++) {
            if (conf[i].enabled && tries[i] < PHY_BOOT_TRIES &&
                phy_apply_port(sock, i, &conf[i]) == PHY_APPLY_CHANGED) {
                char line[80];
                tries[i]++;
                (void)snprintf(line, sizeof line, "swguard: PHY options of te%d set\n", i + 1);
                out_str(line);
            }
        }
        phy_close(sock);
        state_unlock(lock_fd);
        (void)sleep((unsigned int)PHY_BOOT_STEP_SECONDS);
    }
    return 0;
}

static int phy_status_main(void)
{
    phy_status_json(g_phy_json, sizeof g_phy_json);
    out_str(g_phy_json);
    out_str("\n");
    return 0;
}

/* The stock port page handler rewrites the 10G and 2.5G bits of the ports
 * it is given. Run it, wait for it and put the stored choices of those
 * ports back; selected is as for phy_apply_stored. A port that the handler
 * did not touch is left alone: a write could restart its link. */
static void run_real_then_phy(const struct request *rq, char **argv, const int *selected)
{
    pid_t pid = fork();
    int status;

    if (pid < 0) {
        exec_real(rq, argv);
    }
    if (pid == 0) {
        exec_real(rq, argv);
    }
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    phy_apply_stored(selected);
}

/* ------------------------------------------------------------------ */
/* request handling                                                    */
/* ------------------------------------------------------------------ */

/* Beginnings of the commands that show accounts, shared secrets or files.
 * A command reaches this list only when it is in STOCK_GET_COMMANDS, so a
 * shortened category name cannot pass it. The RMON event pages show the
 * SNMP communities. */
static const char *const NON_ADMIN_HIDDEN_GET[] = {
    "sys_acct", "snmp_", "radius_", "tacplus_", "aaa_", "authmgr_", "file_", "home_debug",
    "rmon_event", NULL
};

/* Commands that put a download link into WEBTMP_DIR, or ask whether the
 * file behind one is ready. */
static const char *const LINK_COMMANDS[] = {
    "file_backup", "file_bakStatus", "diag_techGen", "diag_techGenStatus", NULL
};

static int cmd_hidden_from_non_admin(const char *cmd)
{
    size_t i;
    for (i = 0; NON_ADMIN_HIDDEN_GET[i] != NULL; i++) {
        if (has_prefix(cmd, NON_ADMIN_HIDDEN_GET[i])) {
            return 1;
        }
    }
    return 0;
}

/* 1 when the browser holds the cookie of the logged-in stock session. */
static int session_is_owned(const struct request *rq)
{
    char path[PATH_CAP];
    struct guard_state st;
    int lock_fd;
    int owned;

    if (!rq->has_cookie) {
        return 0;
    }
    lock_fd = state_lock();
    if (lock_fd < 0) {
        return 0;
    }
    state_path(rq, path);
    state_load(path, &st);
    state_unlock(lock_fd);
    owned = st.active[0] != '\0' && token_equal(st.active, rq->cookie);
    if (!owned) {
        return 0;
    }
    stock_session_path(rq, path);
    return access(path, F_OK) == 0;
}

/*
 * The stock programs end a session that stayed idle for the time set for
 * the web interface, a setting this program cannot read. For a command that
 * never reaches them the stock get program is asked: its smallest command
 * checks the session, renews the idle time and answers with
 * SESSION_PROBE_MARK in its text. Returns 1 when the session is alive.
 */
static int stock_session_alive(void)
{
    static char arg_program[] = "get.cgi";
    static char env_query[] = SESSION_PROBE_QUERY;
    static char env_method[] = "REQUEST_METHOD=GET";
    char text[512];
    char *argv[2];
    size_t total = 0;
    int waited_ms = 0;
    int fds[2];
    int status;
    pid_t pid;

    if (pipe(fds) != 0) {
        return 0;
    }
    pid = fork();
    if (pid < 0) {
        (void)close(fds[0]);
        (void)close(fds[1]);
        return 0;
    }
    if (pid == 0) {
        int null_fd = open(NULL_DEV, O_RDONLY);
        if (null_fd < 0 || dup2(null_fd, 0) != 0 || dup2(fds[1], 1) != 1) {
            _exit(127);
        }
        (void)close(null_fd);
        (void)close(fds[0]);
        (void)close(fds[1]);
        (void)unsetenv("CONTENT_LENGTH");
        (void)unsetenv("CONTENT_TYPE");
        if (putenv(env_query) != 0 || putenv(env_method) != 0) {
            _exit(127);
        }
        argv[0] = arg_program;
        argv[1] = NULL;
        (void)execv(REAL_CGI_DIR "/get.cgi", argv);
        _exit(127);
    }
    (void)close(fds[1]);
    while (total + 1 < sizeof text && waited_ms < SESSION_PROBE_SECONDS * 1000) {
        struct pollfd pfd;
        ssize_t n;
        int ready;

        pfd.fd = fds[0];
        pfd.events = POLLIN;
        pfd.revents = 0;
        ready = poll(&pfd, 1, 500);
        if (ready < 0 && errno != EINTR) {
            break;
        }
        if (ready <= 0) {
            waited_ms += 500;
            continue;
        }
        n = read(fds[0], text + total, sizeof text - 1 - total);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    (void)close(fds[0]);
    if (waited_ms >= SESSION_PROBE_SECONDS * 1000) {
        (void)kill(pid, SIGKILL);
    }
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    text[total] = '\0';
    return strstr(text, SESSION_PROBE_MARK) != NULL;
}

/*
 * Where the login attempt recorded in st stands. An attempt that the
 * stock login program did not pick up in LOGIN_START_SECONDS (the stock
 * set program refused the request) or did not finish in
 * LOGIN_PENDING_SECONDS counts as none.
 */
static enum login_attempt login_attempt_state(const struct request *rq,
                                              const struct guard_state *st, long now)
{
    long age = now - st->pending_at;
    int status;

    if (st->pending[0] == '\0' || age < 0 || age > LOGIN_PENDING_SECONDS) {
        return ATTEMPT_NONE;
    }
    status = stock_login_status(rq);
    if (status == 1) {
        return ATTEMPT_ACCEPTED;
    }
    if (status == 2) {
        return ATTEMPT_REFUSED;
    }
    if (status == 3) {
        return ATTEMPT_TOO_MANY;
    }
    if (status < 0 && age > LOGIN_START_SECONDS) {
        return ATTEMPT_NONE;
    }
    return ATTEMPT_RUNNING;
}

/* Answer home_loginStatus in place of the stock program, so that the
 * verdict and the cookie change come from one reading of the result. */
static void handle_login_status(const struct request *rq)
{
    char path[PATH_CAP];
    char status_file[PATH_CAP];
    struct guard_state st;
    enum login_attempt attempt;
    int lock_fd;
    long now = uptime_seconds();

    lock_fd = state_lock();
    if (lock_fd < 0) {
        reply_login_status("fail", "'Internal error'");
        return;
    }
    state_path(rq, path);
    state_load(path, &st);
    attempt = login_attempt_state(rq, &st, now);

    if (st.pending[0] == '\0' || !rq->has_cookie || !token_equal(st.pending, rq->cookie)) {
        int owned = rq->has_cookie && st.active[0] != '\0' && token_equal(st.active, rq->cookie);
        state_unlock(lock_fd);
        if (owned) {
            reply_login_status("ok", NULL);
        } else if (attempt == ATTEMPT_RUNNING) {
            reply_login_status("fail", "'Another login from this address is in progress. "
                                       "Try again in a minute.'");
        } else {
            reply_login_status("fail", "lang('login','errLoginUserInvalid')");
        }
        return;
    }
    if (attempt == ATTEMPT_RUNNING) {
        state_unlock(lock_fd);
        reply_login_status("authing", NULL);
        return;
    }
    stock_status_path(rq, status_file);
    if (attempt == ATTEMPT_ACCEPTED) {
        strcpy(st.active, st.pending);
        st.pending[0] = '\0';
        if (state_store(path, &st) != 0) {
            state_unlock(lock_fd);
            reply_login_status("fail", "'Internal error'");
            return;
        }
        (void)unlink(status_file);
        state_unlock(lock_fd);
        reply_login_status("ok", NULL);
        return;
    }
    st.pending[0] = '\0';
    (void)state_store(path, &st);
    (void)unlink(status_file);
    state_unlock(lock_fd);
    reply_login_status("fail", attempt == ATTEMPT_TOO_MANY ? "lang('login','errLoginSessionNum')"
                                                           : "lang('login','errLoginUserInvalid')");
}

/*
 * Start of a login. The stock result file is shared by every browser of
 * one family at one address, so a second login must not start while the
 * stock login program still works on the first one: its result could be
 * collected by the wrong browser. A request that arrives meanwhile is
 * answered without starting anything; so is a repeated request of the
 * browser whose login has just been accepted.
 * The number of state files is bounded. When all are in use, the login
 * that has waited longest for its result makes room.
 * Returns 1 when the stock program must run, 0 when the reply is done.
 */
static int handle_login_start(const struct request *rq)
{
    char path[PATH_CAP];
    char status_file[PATH_CAP];
    char header[160];
    struct guard_state st;
    enum login_attempt attempt;
    int lock_fd;
    long now = uptime_seconds();

    lock_fd = state_lock();
    if (lock_fd < 0) {
        reply_error("internal error", "");
        return 0;
    }
    state_path(rq, path);
    state_load(path, &st);
    attempt = login_attempt_state(rq, &st, now);
    if (attempt == ATTEMPT_RUNNING ||
        (attempt == ATTEMPT_ACCEPTED && rq->has_cookie && token_equal(st.pending, rq->cookie))) {
        state_unlock(lock_fd);
        reply_json("{\"status\":\"ok\",\"msgType\":\"save_success\",\"msg\":\"\"}");
        return 0;
    }
    if (st.active[0] == '\0' && st.pending[0] == '\0') {
        char oldest[PATH_CAP + NAME_MAX + 2];
        if (state_prune(now, oldest, sizeof oldest) >= STATE_FILES_MAX) {
            /* Every place is taken. Logins that were started and left must
             * not keep others out: the oldest of them gives up its place.
             * A place with a stock session is never given up. */
            if (oldest[0] == '\0') {
                state_unlock(lock_fd);
                guard_log(rq, "state-full");
                reply_error("too many login attempts, try again later", "");
                return 0;
            }
            (void)unlink(oldest);
            guard_log(rq, "state-evict");
        }
    }
    if (new_token(st.pending) != 0) {
        state_unlock(lock_fd);
        reply_error("internal error", "");
        return 0;
    }
    st.pending_at = now;
    if (state_store(path, &st) != 0) {
        state_unlock(lock_fd);
        reply_error("internal error", "");
        return 0;
    }
    stock_status_path(rq, status_file);
    (void)unlink(status_file);
    state_unlock(lock_fd);

    (void)snprintf(header, sizeof header,
                   "Set-Cookie: %s=%s; Path=/; HttpOnly; SameSite=Strict%s\r\n", cookie_name(rq),
                   st.pending, rq->is_https ? "; Secure" : "");
    out_str(header);
    return 1;
}

static void forget_session(const struct request *rq)
{
    char path[PATH_CAP];
    struct guard_state st;
    int lock_fd = state_lock();

    if (lock_fd < 0) {
        return;
    }
    state_path(rq, path);
    state_load(path, &st);
    st.active[0] = '\0';
    (void)state_store(path, &st);
    state_unlock(lock_fd);
}

/*
 * The three stock programs for configuration uploads read lines, with a
 * buffer for UPLOAD_LINE_CAP characters, until one begins with
 * UPLOAD_PART_LINE, and never notice the end of their input: a body
 * without such a line keeps them busy for ever. Walk the head of the body
 * the way they do, then give the body back. Returns 1 when they will find
 * the line and have the whole body in front of them.
 */
static int upload_head_is_usable(void)
{
    static char head[UPLOAD_HEAD_CAP];
    size_t mark_len = strlen(UPLOAD_PART_LINE);
    size_t total = 0;
    size_t pos = 0;
    int found = 0;

    while (total < sizeof head) {
        ssize_t n = read(0, head + total, sizeof head - total);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    while (pos < total && !found) {
        size_t len = 0;

        if (total - pos >= mark_len && memcmp(head + pos, UPLOAD_PART_LINE, mark_len) == 0) {
            found = 1;
        }
        while (len < UPLOAD_LINE_CAP && pos + len < total && head[pos + len] != '\n') {
            len++;
        }
        if (len < UPLOAD_LINE_CAP && pos + len < total) {
            len++;
        }
        pos += len;
    }
    if (!found) {
        return 0;
    }
    if (lseek(0, 0, SEEK_SET) == 0) {
        return 1;
    }
    /* A pipe: what was read is gone from it. boa uses a pipe for a body of
     * up to 4095 bytes, and such a body is in head from end to end. */
    return total < sizeof head && restore_stdin(head, total) == 0;
}

static int serve_upload(const struct request *rq, char **argv)
{
    if (strcmp(rq->method, "POST") != 0 || !origin_is_same(rq) || !session_is_owned(rq) ||
        stock_session_privilege(rq) != ADMIN_PRIVILEGE) {
        guard_log(rq, "upload-refused");
        out_str("\n\nNot authorized");
        return 1;
    }
    if (strcmp(rq->script, "httpupload.cgi") != 0 && !upload_head_is_usable()) {
        guard_log(rq, "upload-form");
        out_str("\n\nNot a file upload");
        return 1;
    }
    exec_real(rq, argv);
    return 1;
}

static int serve_get(struct request *rq, char **argv)
{
    const char *query = env_or_empty("QUERY_STRING");
    struct pair_scan scan;
    enum check_status status;

    if (strcmp(rq->method, "GET") != 0) {
        guard_log(rq, "method");
        reply_error("method not allowed", "");
        return 0;
    }
    memset(&scan, 0, sizeof scan);
    status = strlen(query) < BODY_CAP ? check_pairs(query, strlen(query), GET_QUERY_PAIRS_MAX, &scan)
                                      : CHECK_BAD_FORMAT;
    if (status != CHECK_OK || !scan.cmd_seen || !cmd_is_well_formed(scan.cmd)) {
        guard_log(rq, "bad-query");
        reply_error(check_message(status), scan.bad_name);
        return 0;
    }
    strcpy(rq->cmd, scan.cmd);

    if (strcmp(rq->cmd, "home_login") == 0) {
        exec_real(rq, argv);
    }
    if (strcmp(rq->cmd, "home_loginStatus") == 0) {
        handle_login_status(rq);
        return 0;
    }
    if (!session_is_owned(rq)) {
        reply_not_auth();
        return 0;
    }
    if (strcmp(rq->cmd, PHY_CMD) != 0 &&
        !cmd_in_table(rq->cmd, STOCK_GET_COMMANDS, STOCK_GET_COUNT)) {
        reply_unknown_command(rq);
        return 0;
    }
    if (stock_session_privilege(rq) != ADMIN_PRIVILEGE && cmd_hidden_from_non_admin(rq->cmd)) {
        guard_log(rq, "privilege");
        reply_error("administrator rights required", "");
        return 0;
    }
    if (strcmp(rq->cmd, PHY_CMD) == 0) {
        if (!stock_session_alive()) {
            reply_not_auth();
            return 0;
        }
        serve_phy_get();
        return 0;
    }
    if (name_in_list(rq->cmd, strlen(rq->cmd), LINK_COMMANDS)) {
        sweep_spawn();
    }
    exec_real(rq, argv);
    return 1;
}

/* Save and Logout in the top bar of the pages are sent with GET; every other
 * change is a POST. */
static int cmd_is_sent_with_get(const char *cmd)
{
    return strcmp(cmd, "home_save") == 0 || strcmp(cmd, "home_logout") == 0;
}

static int serve_set(struct request *rq, char **argv)
{
    const char *query = env_or_empty("QUERY_STRING");
    struct pair_scan query_scan;
    struct pair_scan body_scan;
    enum check_status status;
    const char *inner;
    size_t inner_len;
    long body_len;
    int with_get = strcmp(rq->method, "GET") == 0;

    if (!with_get && strcmp(rq->method, "POST") != 0) {
        guard_log(rq, "method");
        reply_error("method not allowed", "");
        return 0;
    }
    memset(&query_scan, 0, sizeof query_scan);
    status = strlen(query) < BODY_CAP
                 ? check_pairs(query, strlen(query), SET_QUERY_PAIRS_MAX, &query_scan)
                 : CHECK_BAD_FORMAT;
    if (status != CHECK_OK || !query_scan.cmd_seen || !cmd_is_well_formed(query_scan.cmd)) {
        guard_log(rq, "bad-query");
        reply_error(check_message(status), query_scan.bad_name);
        return 0;
    }
    strcpy(rq->cmd, query_scan.cmd);
    if (with_get && !cmd_is_sent_with_get(rq->cmd)) {
        guard_log(rq, "method");
        reply_error("method not allowed", "");
        return 0;
    }

    /* A GET carries no body: standard input stays as the web server left it. */
    body_len = with_get ? 0 : read_body();
    if (body_len < 0) {
        guard_log(rq, "body-size");
        reply_error("request too large", "");
        return 0;
    }
    /* The pages send the form text as the only key of a JSON object, between
     * a start and an end marker. The stock parser knows nothing of the
     * object: it cuts the whole body at '&' and '=', so the brackets end up
     * in the name of the first pair and in the value of the last one. Those
     * must be the two markers, or a real field would get the brackets. */
    inner = g_body;
    inner_len = (size_t)body_len;
    if (inner_len >= 2 && memcmp(inner, "{\"", 2) == 0) {
        static const char head[] = "{\"_ds=1&";
        static const char tail[] = "&_de=1\":{}}";
        size_t head_len = sizeof head - 1;
        size_t tail_len = sizeof tail - 1;

        /* The two share the '&' when nothing stands between the markers. */
        if (inner_len < head_len + tail_len - 1 || memcmp(inner, head, head_len) != 0 ||
            memcmp(inner + inner_len - tail_len, tail, tail_len) != 0) {
            guard_log(rq, "bad-body");
            reply_error("malformed request", "");
            return 0;
        }
        inner += 2;
        inner_len -= 7;
    }
    memset(&body_scan, 0, sizeof body_scan);
    status = check_pairs(inner, inner_len, BODY_PAIRS_MAX, &body_scan);
    if (status != CHECK_OK) {
        guard_log(rq, "bad-body");
        reply_error(check_message(status), body_scan.bad_name);
        return 0;
    }
    if (!origin_is_same(rq)) {
        guard_log(rq, "origin");
        reply_error("request from another site refused", "");
        return 0;
    }

    if (strcmp(rq->cmd, "home_loginAuth") == 0) {
        if (!handle_login_start(rq)) {
            return 0;
        }
    } else {
        int privilege;
        if (!session_is_owned(rq)) {
            reply_not_auth();
            return 0;
        }
        privilege = stock_session_privilege(rq);
        if (strcmp(rq->cmd, "home_logout") == 0) {
            forget_session(rq);
        } else if (privilege != ADMIN_PRIVILEGE) {
            guard_log(rq, "privilege");
            reply_error("administrator rights required", "");
            return 0;
        }
        if (strcmp(rq->cmd, PHY_CMD) != 0 &&
            !cmd_in_table(rq->cmd, STOCK_SET_COMMANDS, STOCK_SET_COUNT)) {
            reply_unknown_command(rq);
            return 0;
        }
        if (name_in_list(rq->cmd, strlen(rq->cmd), LINK_COMMANDS)) {
            sweep_spawn();
        }
    }
    if (strcmp(rq->cmd, PHY_CMD) == 0) {
        if (!stock_session_alive()) {
            reply_not_auth();
            return 0;
        }
        serve_phy_set(rq, inner, inner_len);
        return 0;
    }
    if (!with_get && restore_stdin(g_body, (size_t)body_len) != 0) {
        reply_error("internal error", "");
        return 0;
    }
    if (strcmp(rq->cmd, "port_portEdit") == 0 && phy_stored_any()) {
        char list[PHY_PORTS * 8];
        int selected[PHY_PORTS];
        int known = param_count(inner, inner_len, "portList") == 1 &&
                    param_value(inner, inner_len, "portList", list, sizeof list) > 0 &&
                    phy_ports_of_list(list, selected);
        run_real_then_phy(rq, argv, known ? selected : NULL);
        return 0;
    }
    exec_real(rq, argv);
    return 1;
}

/* The stock login program is started by the polld daemon with the process
 * number of the request as its argument, never by the web server. */
static int serve_login(const struct request *rq, char **argv)
{
    const char *p;

    if (getenv("GATEWAY_INTERFACE") != NULL || getenv("REQUEST_METHOD") != NULL ||
        argv[1] == NULL || argv[1][0] == '\0' || argv[2] != NULL) {
        out_str("Status: 404 Not Found\r\n\r\n");
        return 1;
    }
    for (p = argv[1]; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return 1;
        }
    }
    exec_real(rq, argv);
    return 1;
}

static int cgi_main(const char *script, enum script_kind kind, char **argv)
{
    struct request rq;

    if (kind == SCRIPT_LOGIN) {
        memset(&rq, 0, sizeof rq);
        rq.script = script;
        rq.addr = rq.addr_raw;
        return serve_login(&rq, argv);
    }
    if (!request_init(&rq, script, kind)) {
        out_str("Status: 400 Bad Request\r\n\r\n");
        return 1;
    }
    if (kind == SCRIPT_UPLOAD) {
        return serve_upload(&rq, argv);
    }
    if (kind == SCRIPT_GET) {
        return serve_get(&rq, argv);
    }
    return serve_set(&rq, argv);
}

/* ------------------------------------------------------------------ */
/* boot tasks                                                          */
/* ------------------------------------------------------------------ */

/* Run a program with stdin on the null device and stdout in the file
 * out_path, or on the null device when out_path is NULL; wait at most
 * CHILD_TIMEOUT_SECONDS. Returns 0 when it exited with status 0. */
static int run_program(const char *path, char *const argv[], char *const envp[],
                       const char *out_path)
{
    pid_t pid = fork();
    int waited;
    int status;

    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        int fd = open(NULL_DEV, O_RDWR);
        if (fd >= 0) {
            (void)dup2(fd, 0);
            (void)dup2(fd, 1);
            if (fd > 2) {
                (void)close(fd);
            }
        }
        if (out_path != NULL) {
            int out_fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (out_fd < 0 || dup2(out_fd, 1) != 1) {
                _exit(127);
            }
            if (out_fd > 2) {
                (void)close(out_fd);
            }
        }
        (void)execve(path, argv, envp);
        _exit(127);
    }
    for (waited = 0; waited < CHILD_TIMEOUT_SECONDS; waited++) {
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) {
            return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
        }
        if (done < 0 && errno != EINTR) {
            return -1;
        }
        (void)sleep(1);
    }
    (void)kill(pid, SIGKILL);
    (void)waitpid(pid, &status, 0);
    return -1;
}

static int files_are_equal(const char *path_a, const char *path_b)
{
    static char buf_a[4096];
    static char buf_b[4096];
    long len_a = read_small_file(path_a, buf_a, sizeof buf_a);
    long len_b = read_small_file(path_b, buf_b, sizeof buf_b);

    return len_a > 0 && len_a == len_b && memcmp(buf_a, buf_b, (size_t)len_a) == 0;
}

static int file_has_content(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
}

/*
 * The kernel pool has little to work with this early after power-on and
 * the unit has no hardware generator. Mix in timer jitter and data that
 * differs between units before any key is made. Writing to the device
 * only mixes; it claims no entropy.
 */
static void stir_random_pool(void)
{
    static unsigned char block[512];
    static const char *const sources[] = {
        ROOT_PREFIX "/proc/interrupts", ROOT_PREFIX "/proc/stat",
        ROOT_PREFIX "/proc/meminfo", ROOT_PREFIX "/proc/uptime", BOARD_INFO_DEV, NULL
    };
    int out = open(URANDOM_DEV, O_WRONLY);
    unsigned long acc = 2166136261UL;
    unsigned int round;
    size_t i;

    if (out < 0) {
        return;
    }
    for (i = 0; sources[i] != NULL; i++) {
        int in = open(sources[i], O_RDONLY);
        if (in >= 0) {
            unsigned int chunk;
            for (chunk = 0; chunk < 16; chunk++) {
                ssize_t n = read(in, block, sizeof block);
                if (n <= 0) {
                    break;
                }
                (void)write_all(out, (const char *)block, (size_t)n);
            }
            (void)close(in);
        }
    }
    for (round = 0; round < 64; round++) {
        for (i = 0; i < sizeof block; i++) {
            struct timespec ts;
            volatile unsigned int spin;
            (void)clock_gettime(CLOCK_MONOTONIC, &ts);
            acc = (acc ^ (unsigned long)ts.tv_nsec) * 16777619UL;
            for (spin = 0; spin < (acc & 31U); spin++) {
            }
            block[i] = (unsigned char)(acc ^ (acc >> 11) ^ (acc >> 23));
        }
        (void)write_all(out, (const char *)block, sizeof block);
    }
    (void)close(out);
}

/*
 * 1 when the certificate file holds the public key of the private key
 * file. The openssl program prints both keys; a file it cannot read gives
 * no text and so no match.
 */
static int tls_pair_matches(char *const envp[])
{
    static char arg_program[] = "openssl";
    static char arg_pkey[] = "pkey";
    static char arg_x509[] = "x509";
    static char arg_in[] = "-in";
    static char arg_key_file[] = TLS_KEY_FILE;
    static char arg_cert_file[] = TLS_CERT_FILE;
    static char arg_pubout[] = "-pubout";
    static char arg_noout[] = "-noout";
    static char arg_pubkey[] = "-pubkey";
    char *key_argv[6];
    char *cert_argv[7];
    int same;

    key_argv[0] = arg_program;
    key_argv[1] = arg_pkey;
    key_argv[2] = arg_in;
    key_argv[3] = arg_key_file;
    key_argv[4] = arg_pubout;
    key_argv[5] = NULL;
    cert_argv[0] = arg_program;
    cert_argv[1] = arg_x509;
    cert_argv[2] = arg_in;
    cert_argv[3] = arg_cert_file;
    cert_argv[4] = arg_noout;
    cert_argv[5] = arg_pubkey;
    cert_argv[6] = NULL;
    same = run_program(OPENSSL_BIN, key_argv, envp, TLS_KEY_PUB) == 0 &&
           run_program(OPENSSL_BIN, cert_argv, envp, TLS_CERT_PUB) == 0 &&
           files_are_equal(TLS_KEY_PUB, TLS_CERT_PUB);
    (void)unlink(TLS_KEY_PUB);
    (void)unlink(TLS_CERT_PUB);
    return same;
}

/*
 * The firmware copies one certificate and private key, the same in every
 * unit, to KEY_DIR when none is there. Replace that pair, or a missing
 * one, with a pair made on this unit. So is a pair whose halves do not
 * belong together: the two files are put in place one after the other, and
 * the power can fail in between; the web server cannot serve HTTPS with
 * such a pair.
 * Returns a word for the console line.
 */
static const char *boot_tls_key(void)
{
    static char arg_req[] = "req";
    static char arg_new[] = "-new";
    static char arg_x509[] = "-x509";
    static char arg_sha256[] = "-sha256";
    /* The unit has no battery clock and may make the key before the time
     * is set, so the certificate must not run out for the life of the unit. */
    static char arg_days[] = "-days";
    static char arg_days_value[] = "36500";
    static char arg_nodes[] = "-nodes";
    static char arg_newkey[] = "-newkey";
    static char arg_newkey_value[] = "rsa:2048";
    static char arg_subj[] = "-subj";
    static char arg_subj_value[] = "/CN=switch";
    static char arg_out[] = "-out";
    static char arg_out_value[] = TLS_CERT_NEW;
    static char arg_keyout[] = "-keyout";
    static char arg_keyout_value[] = TLS_KEY_NEW;
    static char arg_config[] = "-config";
    static char arg_config_value[] = OPENSSL_CNF;
    static char arg_program[] = "openssl";
    static char env_home[] = "HOME=" STATE_DIR;
    static char env_path[] = "PATH=/bin:/sbin:/usr/bin";
    char *argv[19];
    char *envp[3];
    const char *made = "new";

    envp[0] = env_home;
    envp[1] = env_path;
    envp[2] = NULL;
    /* Left behind when the power failed while a pair was being made. */
    (void)unlink(TLS_KEY_NEW);
    (void)unlink(TLS_CERT_NEW);
    if (file_has_content(TLS_KEY_FILE) && file_has_content(TLS_CERT_FILE) &&
        !files_are_equal(TLS_KEY_FILE, STOCK_TLS_KEY)) {
        if (tls_pair_matches(envp)) {
            return "kept";
        }
        made = "new, the old key and certificate did not belong together";
    }
    argv[0] = arg_program;
    argv[1] = arg_req;
    argv[2] = arg_new;
    argv[3] = arg_x509;
    argv[4] = arg_sha256;
    argv[5] = arg_days;
    argv[6] = arg_days_value;
    argv[7] = arg_nodes;
    argv[8] = arg_newkey;
    argv[9] = arg_newkey_value;
    argv[10] = arg_subj;
    argv[11] = arg_subj_value;
    argv[12] = arg_out;
    argv[13] = arg_out_value;
    argv[14] = arg_keyout;
    argv[15] = arg_keyout_value;
    argv[16] = arg_config;
    argv[17] = arg_config_value;
    argv[18] = NULL;

    (void)mkdir(KEY_DIR, 0755);
    if (run_program(OPENSSL_BIN, argv, envp, NULL) != 0 || !file_has_content(TLS_KEY_NEW) ||
        !file_has_content(TLS_CERT_NEW)) {
        (void)unlink(TLS_KEY_NEW);
        (void)unlink(TLS_CERT_NEW);
        return "FAILED, the files in place stay in use";
    }
    (void)chmod(TLS_KEY_NEW, 0600);
    if (rename(TLS_KEY_NEW, TLS_KEY_FILE) != 0 || rename(TLS_CERT_NEW, TLS_CERT_FILE) != 0) {
        return "FAILED, could not replace the files";
    }
    return made;
}

static const char *boot_ssh_key(void)
{
    static char arg_program[] = "ssh-keygen";
    static char arg_quiet[] = "-q";
    static char arg_type[] = "-t";
    static char arg_type_value[] = "ecdsa";
    static char arg_bits[] = "-b";
    static char arg_bits_value[] = "256";
    static char arg_pass[] = "-N";
    static char arg_pass_value[] = "";
    static char arg_file[] = "-f";
    static char arg_file_value[] = SSH_ECDSA_KEY_NEW;
    static char env_home[] = "HOME=" STATE_DIR;
    static char env_path[] = "PATH=/bin:/sbin:/usr/bin";
    char *argv[11];
    char *envp[3];

    /* The key is made under another name and renamed, so that a file with
     * the final name is always a whole key. */
    (void)unlink(SSH_ECDSA_KEY_NEW);
    (void)unlink(SSH_ECDSA_KEY_NEW ".pub");
    if (file_has_content(SSH_ECDSA_KEY_FILE)) {
        return "kept";
    }
    argv[0] = arg_program;
    argv[1] = arg_quiet;
    argv[2] = arg_type;
    argv[3] = arg_type_value;
    argv[4] = arg_bits;
    argv[5] = arg_bits_value;
    argv[6] = arg_pass;
    argv[7] = arg_pass_value;
    argv[8] = arg_file;
    argv[9] = arg_file_value;
    argv[10] = NULL;
    envp[0] = env_home;
    envp[1] = env_path;
    envp[2] = NULL;

    (void)mkdir(KEY_DIR, 0755);
    if (run_program(SSH_KEYGEN_BIN, argv, envp, NULL) != 0 ||
        !file_has_content(SSH_ECDSA_KEY_NEW)) {
        (void)unlink(SSH_ECDSA_KEY_NEW);
        (void)unlink(SSH_ECDSA_KEY_NEW ".pub");
        return "FAILED";
    }
    (void)chmod(SSH_ECDSA_KEY_NEW, 0600);
    if (rename(SSH_ECDSA_KEY_NEW ".pub", SSH_ECDSA_KEY_FILE ".pub") != 0 ||
        rename(SSH_ECDSA_KEY_NEW, SSH_ECDSA_KEY_FILE) != 0) {
        (void)unlink(SSH_ECDSA_KEY_NEW);
        (void)unlink(SSH_ECDSA_KEY_NEW ".pub");
        return "FAILED, could not put the key in place";
    }
    return "new";
}

static int boot_main(void)
{
    const char *tls;
    const char *ssh;
    char line[200];
    struct stat st;

    (void)mkdir(STATE_DIR, 0700);
    (void)chmod(STATE_DIR, 0700);
    /* The vendor software leaves this private key, made for its login
     * page, readable by every account. */
    if (stat(LOGIN_RSA_KEY_FILE, &st) == 0 && (st.st_mode & 077) != 0) {
        (void)chmod(LOGIN_RSA_KEY_FILE, 0600);
    }
    stir_random_pool();
    tls = boot_tls_key();
    ssh = boot_ssh_key();
    (void)snprintf(line, sizeof line, "swguard: TLS key %s; SSH ECDSA host key %s\n", tls, ssh);
    out_str(line);
    return 0;
}

/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    const char *name;

    if (argc < 1 || argv[0] == NULL) {
        return 1;
    }
    name = path_basename(argv[0]);
    if (strcmp(name, "get.cgi") == 0) {
        return cgi_main("get.cgi", SCRIPT_GET, argv);
    }
    if (strcmp(name, "set.cgi") == 0) {
        return cgi_main("set.cgi", SCRIPT_SET, argv);
    }
    if (strcmp(name, "login.cgi") == 0) {
        return cgi_main("login.cgi", SCRIPT_LOGIN, argv);
    }
    if (strcmp(name, "httpupload.cgi") == 0) {
        return cgi_main("httpupload.cgi", SCRIPT_UPLOAD, argv);
    }
    if (strcmp(name, "httprestorecfg.cgi") == 0) {
        return cgi_main("httprestorecfg.cgi", SCRIPT_UPLOAD, argv);
    }
    if (strcmp(name, "httpuploadbakcfg.cgi") == 0) {
        return cgi_main("httpuploadbakcfg.cgi", SCRIPT_UPLOAD, argv);
    }
    if (strcmp(name, "httpuploadruncfg.cgi") == 0) {
        return cgi_main("httpuploadruncfg.cgi", SCRIPT_UPLOAD, argv);
    }
    if (argc == 2 && strcmp(argv[1], "boot") == 0) {
        return boot_main();
    }
    if (argc == 2 && strcmp(argv[1], "phy") == 0) {
        return phy_boot_main();
    }
    if (argc == 2 && strcmp(argv[1], "phy-status") == 0) {
        return phy_status_main();
    }
    out_str("swguard: request filter for the switch web interface; not for direct use\n");
    return 2;
}
