#ifndef DR_DARWIN_SHIM_H
#define DR_DARWIN_SHIM_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#define DR_CDHASH_LEN 20

#define DR_POWER_WILL_SLEEP 1
#define DR_POWER_DID_WAKE 2

#define DR_PATH_OK            0
#define DR_PATH_ERR_INVALID  -1
#define DR_PATH_ERR_MISSING  -2
#define DR_PATH_ERR_SYMLINK  -3
#define DR_PATH_ERR_WRITABLE -4
#define DR_PATH_ERR_RESOLVE  -5

typedef struct dr_pid_candidate {
  int32_t pid;
  uint64_t start_tvsec;
  uint64_t start_tvusec;
  int32_t app_idx;
} dr_pid_candidate_t;

typedef struct dr_proc_info {
  int32_t pid;
  char proc_name[64];
  char proc_path[512];
} dr_proc_info_t;

typedef struct dr_proc_identity {
  int32_t pid;
  uint64_t start_tvsec;
  uint64_t start_tvusec;
  char proc_name[64];
  char proc_path[512];
} dr_proc_identity_t;

typedef struct dr_peer_info {
  int32_t ok;
  int32_t err_no;
  int32_t cs_status_err;
  int32_t cdhash_err;
  pid_t pid;
  uid_t euid;
  uint32_t cs_flags;
  uint8_t cdhash[DR_CDHASH_LEN];
  uint32_t cs_valid_mask;
  uint32_t cs_runtime_mask;
  uint32_t cs_debugged_mask;
} dr_peer_info_t;

typedef struct dr_sock_endpoint {
  int32_t pid;
  uint8_t family; /* AF_INET=2, AF_INET6=30 */
  uint8_t proto;  /* IPPROTO_TCP=6, IPPROTO_UDP=17 */
  uint16_t local_port;
  uint16_t remote_port;
  uint8_t is_listen;
  uint8_t reserved;
  uint8_t remote_addr[16];
  char proc_name[64];
} dr_sock_endpoint_t;

typedef struct dr_pid_peer {
  uint8_t family; /* AF_INET=2, AF_INET6=30 */
  uint8_t proto;  /* IPPROTO_TCP=6, IPPROTO_UDP=17 */
  uint16_t remote_port;
  uint8_t remote_addr[16];
} dr_pid_peer_t;

/* Peer verification via LOCAL_PEERTOKEN + csops_audittoken */
dr_peer_info_t dr_inspect_peer_fd(int fd);
int32_t dr_get_console_uid(uid_t *out_uid);

/* Power management */
int32_t dr_power_start(void);
void dr_power_stop(void);

/* SCDynamicStore network config watcher */
int32_t dr_netwatch_start(void);
void dr_netwatch_stop(void);

/* Process & socket inspection via proc_pidinfo */
int32_t dr_scan_sockets(dr_sock_endpoint_t *out, int32_t max_out, int32_t *out_count);
int32_t dr_scan_pid_peers(int32_t pid, const uint8_t phys_ip4[4],
                          int32_t has_phys_ip4, dr_pid_peer_t *out,
                          int32_t max_out, int32_t *out_count);
int32_t dr_list_processes(dr_proc_info_t *out, int32_t max_out, int32_t *out_count);
int32_t dr_get_process_identity(int32_t pid, dr_proc_identity_t *out);
int32_t dr_pid_owns_socket(int32_t pid, uint64_t start_tvsec,
                           uint64_t start_tvusec, uint8_t proto,
                           uint16_t lport, uint8_t raddr_family,
                           const uint8_t *raddr, uint16_t rport);
int32_t dr_match_socket_batch(const dr_pid_candidate_t *cands,
                              int32_t cand_count, uint8_t family,
                              uint8_t proto, uint16_t lport,
                              const uint8_t *raddr, uint16_t rport,
                              int32_t *out_matched_idx);
int32_t dr_list_all_pids(int32_t *out_pids, int32_t max_out, int32_t *out_count);
int32_t dr_get_pid_path(int32_t pid, char *out_buf, size_t out_len);
int32_t dr_has_socket_fd(int32_t pid);
int32_t dr_realpath_nofollow(const char *path, char *out, size_t out_len);
int32_t dr_find_process_by_name_substr(const char *substr);

/* Ephemeral SCDynamicStore DNS management */
int32_t dr_dns_set_ephemeral(const char *key, const char *dns_ip);
int32_t dr_dns_clear_ephemeral(const char *key);
int32_t dr_dns_get_interface_servers(const char *ifname, char *out_buf, size_t out_len);
int32_t dr_dns_get_setup_servers(const char *ifname_filter, char *out_buf, size_t out_len);
int32_t dr_dns_get_openvpn_setup_servers(char *out_buf, size_t out_len);
int32_t dr_dns_get_global_servers(char *out_buf, size_t out_len, char *out_cfg_id, size_t out_cfg_len);
int32_t dr_get_primary_interface(char *out_buf, size_t out_len);
int32_t dr_get_primary_service(char *out_buf, size_t out_len);
int32_t dr_get_service_ipv4_ifaces(char *out_buf, size_t out_len);
int32_t dr_get_global_proxies(char *out_buf, size_t out_len);
int32_t dr_utun_owner_pid(const char *ifname);
int32_t dr_if_rx_bytes(const char *ifname, uint64_t *out_bytes);
int32_t dr_if_tx_bytes(const char *ifname, uint64_t *out_bytes);
int32_t dr_if_traffic_bytes(const char *ifname, uint64_t *out_rx, uint64_t *out_tx);

/* Safe root->console-user file reading (openat hop-by-hop O_NOFOLLOW) */
int32_t dr_get_console_user_home(uid_t *out_uid, char *out_home, size_t out_len);
int32_t dr_safe_list_user_dir(uid_t expected_uid, const char *base_dir,
                              const char *rel_dir, char *out_buf, size_t out_len);
int32_t dr_safe_read_user_file(uid_t expected_uid, const char *base_dir,
                               const char *rel_path, char *out_buf,
                               size_t max_bytes, size_t *out_len);

/* utun creation (returns fd >= 0, writes ifname e.g. utun7) */
int32_t dr_open_utun(char *out_ifname, size_t out_len);

/* Utility: get interface index & MTU */
int32_t dr_set_iface_mtu(const char *ifname, int32_t mtu);

#endif /* DR_DARWIN_SHIM_H */
