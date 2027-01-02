#define _DARWIN_C_SOURCE

#include "shim.h"

#include <arpa/inet.h>
#include <bsm/libbsm.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <libproc.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_utun.h>
#include <net/route.h>
#include <netinet/in.h>
#include <pthread.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/sys_domain.h>
#include <sys/un.h>
#include <unistd.h>
#include <limits.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <SystemConfiguration/SystemConfiguration.h>

#ifndef SOL_LOCAL
#define SOL_LOCAL 0
#endif

#ifndef LOCAL_PEERTOKEN
#define LOCAL_PEERTOKEN 0x006
#endif

/* XNU codesign constants (sys/codesign.h is private on macOS SDKs) */
#ifndef CS_OPS_STATUS
#define CS_OPS_STATUS 0u
#endif
#ifndef CS_OPS_CDHASH
#define CS_OPS_CDHASH 5u
#endif
#ifndef CS_VALID
#define CS_VALID 0x00000001u
#endif
#ifndef CS_RUNTIME
#define CS_RUNTIME 0x00010000u
#endif
#ifndef CS_DEBUGGED
#define CS_DEBUGGED 0x10000000u
#endif

extern int csops_audittoken(pid_t pid, unsigned int ops, void *useraddr,
                            size_t usersize, audit_token_t *token);

extern void drGoPowerEvent(int event);
extern void drGoNetConfigChanged(void);

/* --- Peer Auth --- */

dr_peer_info_t dr_inspect_peer_fd(int fd) {
  dr_peer_info_t info;
  memset(&info, 0, sizeof(info));
  info.cs_valid_mask = CS_VALID;
  info.cs_runtime_mask = CS_RUNTIME;
  info.cs_debugged_mask = CS_DEBUGGED;

  audit_token_t token;
  memset(&token, 0, sizeof(token));
  socklen_t tlen = (socklen_t)sizeof(token);
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tlen) != 0) {
    info.err_no = errno != 0 ? errno : EPERM;
    return info;
  }
  if (tlen != (socklen_t)sizeof(token)) {
    info.err_no = EINVAL;
    return info;
  }

  info.pid = audit_token_to_pid(token);
  info.euid = audit_token_to_euid(token);

  uint32_t flags = 0;
  if (csops_audittoken(info.pid, CS_OPS_STATUS, &flags, sizeof(flags), &token) != 0) {
    info.cs_status_err = errno != 0 ? errno : EACCES;
  } else {
    info.cs_flags = flags;
  }

  uint8_t cdhash[DR_CDHASH_LEN];
  memset(cdhash, 0, sizeof(cdhash));
  if (csops_audittoken(info.pid, CS_OPS_CDHASH, cdhash, sizeof(cdhash), &token) != 0) {
    info.cdhash_err = errno != 0 ? errno : EACCES;
  } else {
    memcpy(info.cdhash, cdhash, DR_CDHASH_LEN);
  }

  info.ok = 1;
  info.err_no = 0;
  return info;
}

int32_t dr_get_console_uid(uid_t *out_uid) {
  if (out_uid == NULL) {
    return -1;
  }
  *out_uid = 0;
  uid_t uid = 0;
  gid_t gid = 0;
  CFStringRef user = SCDynamicStoreCopyConsoleUser(NULL, &uid, &gid);
  if (user == NULL) {
    return 0; /* No GUI user logged in; only root allowed */
  }
  bool is_loginwindow =
      (CFStringCompare(user, CFSTR("loginwindow"), 0) == kCFCompareEqualTo);
  CFRelease(user);
  if (is_loginwindow) {
    return 0;
  }
  *out_uid = uid;
  return 1;
}

/* --- Power Management --- */

static pthread_mutex_t g_power_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_power_cv = PTHREAD_COND_INITIALIZER;
static int g_power_started = 0;
static int g_power_ready = 0;
static int g_power_init_ok = 0;
static pthread_t g_power_thread;
static CFRunLoopRef g_power_loop = NULL;
static io_connect_t g_power_root_port = IO_OBJECT_NULL;
static IONotificationPortRef g_power_notify_port = NULL;
static io_object_t g_power_notifier = IO_OBJECT_NULL;

static void power_callback(void *refcon, io_service_t service,
                           natural_t messageType, void *messageArgument) {
  (void)refcon;
  (void)service;
  switch (messageType) {
  case kIOMessageCanSystemSleep:
    IOAllowPowerChange(g_power_root_port, (long)messageArgument);
    break;
  case kIOMessageSystemWillSleep:
    drGoPowerEvent(DR_POWER_WILL_SLEEP);
    IOAllowPowerChange(g_power_root_port, (long)messageArgument);
    break;
  case kIOMessageSystemHasPoweredOn:
    drGoPowerEvent(DR_POWER_DID_WAKE);
    break;
  default:
    break;
  }
}

static void *power_thread_main(void *arg) {
  (void)arg;
  IONotificationPortRef notify_port = NULL;
  io_object_t notifier = IO_OBJECT_NULL;
  io_connect_t root_port = IORegisterForSystemPower(
      NULL, &notify_port, power_callback, &notifier);

  pthread_mutex_lock(&g_power_mu);
  if (root_port == IO_OBJECT_NULL || notify_port == NULL) {
    g_power_init_ok = 0;
    g_power_ready = 1;
    pthread_cond_signal(&g_power_cv);
    pthread_mutex_unlock(&g_power_mu);
    return NULL;
  }

  CFRunLoopRef loop = CFRunLoopGetCurrent();
  CFRetain(loop);
  CFRunLoopAddSource(loop, IONotificationPortGetRunLoopSource(notify_port),
                     kCFRunLoopDefaultMode);

  g_power_root_port = root_port;
  g_power_notify_port = notify_port;
  g_power_notifier = notifier;
  g_power_loop = loop;
  g_power_init_ok = 1;
  g_power_ready = 1;
  pthread_cond_signal(&g_power_cv);
  pthread_mutex_unlock(&g_power_mu);

  CFRunLoopRun();

  pthread_mutex_lock(&g_power_mu);
  if (g_power_notify_port != NULL) {
    CFRunLoopRemoveSource(loop,
                          IONotificationPortGetRunLoopSource(g_power_notify_port),
                          kCFRunLoopDefaultMode);
  }
  if (g_power_notifier != IO_OBJECT_NULL) {
    IODeregisterForSystemPower(&g_power_notifier);
    g_power_notifier = IO_OBJECT_NULL;
  }
  if (g_power_notify_port != NULL) {
    IONotificationPortDestroy(g_power_notify_port);
    g_power_notify_port = NULL;
  }
  if (g_power_root_port != IO_OBJECT_NULL) {
    IOServiceClose(g_power_root_port);
    g_power_root_port = IO_OBJECT_NULL;
  }
  if (g_power_loop != NULL) {
    CFRelease(g_power_loop);
    g_power_loop = NULL;
  }
  pthread_mutex_unlock(&g_power_mu);
  return NULL;
}

int32_t dr_power_start(void) {
  pthread_mutex_lock(&g_power_mu);
  if (g_power_started) {
    int ok = g_power_init_ok;
    pthread_mutex_unlock(&g_power_mu);
    return ok ? 0 : -1;
  }
  g_power_ready = 0;
  g_power_init_ok = 0;
  if (pthread_create(&g_power_thread, NULL, power_thread_main, NULL) != 0) {
    pthread_mutex_unlock(&g_power_mu);
    return -1;
  }
  while (!g_power_ready) {
    pthread_cond_wait(&g_power_cv, &g_power_mu);
  }
  int ok = g_power_init_ok;
  if (ok) {
    g_power_started = 1;
  }
  pthread_mutex_unlock(&g_power_mu);
  if (!ok) {
    pthread_join(g_power_thread, NULL);
    return -1;
  }
  return 0;
}

void dr_power_stop(void) {
  pthread_mutex_lock(&g_power_mu);
  if (!g_power_started) {
    pthread_mutex_unlock(&g_power_mu);
    return;
  }
  CFRunLoopRef loop = g_power_loop;
  g_power_started = 0;
  pthread_mutex_unlock(&g_power_mu);

  if (loop != NULL) {
    CFRunLoopStop(loop);
  }
  pthread_join(g_power_thread, NULL);
}

/* --- SCDynamicStore Network Config Watcher --- */

static pthread_mutex_t g_nw_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_nw_cv = PTHREAD_COND_INITIALIZER;
static int g_nw_started = 0;
static int g_nw_ready = 0;
static int g_nw_init_ok = 0;
static pthread_t g_nw_thread;
static CFRunLoopRef g_nw_loop = NULL;
static SCDynamicStoreRef g_nw_store = NULL;
static CFRunLoopSourceRef g_nw_rls = NULL;

static void netwatch_callback(SCDynamicStoreRef store, CFArrayRef changedKeys,
                              void *info) {
  (void)store;
  (void)changedKeys;
  (void)info;
  drGoNetConfigChanged();
}

static void *netwatch_thread_main(void *arg) {
  (void)arg;
  SCDynamicStoreContext ctx;
  memset(&ctx, 0, sizeof(ctx));
  SCDynamicStoreRef store = SCDynamicStoreCreate(
      kCFAllocatorDefault, CFSTR("co.directroute.netwatch"), netwatch_callback,
      &ctx);
  if (store == NULL) {
    pthread_mutex_lock(&g_nw_mu);
    g_nw_init_ok = 0;
    g_nw_ready = 1;
    pthread_cond_signal(&g_nw_cv);
    pthread_mutex_unlock(&g_nw_mu);
    return NULL;
  }

  CFStringRef keys[3] = {
      CFSTR("State:/Network/Global/IPv4"),
      CFSTR("State:/Network/Global/DNS"),
      CFSTR("State:/Network/Global/Proxies"),
  };
  CFStringRef patterns[3] = {
      CFSTR("State:/Network/Service/[^/]+/(IPv4|IPv6|DNS)"),
      CFSTR("State:/Network/Interface/utun[0-9]+/(IPv4|IPv6|Link)"),
      CFSTR("Setup:/Network/Service/[^/]+/DNS"),
  };
  CFArrayRef keyArr = CFArrayCreate(kCFAllocatorDefault, (const void **)keys,
                                    3, &kCFTypeArrayCallBacks);
  CFArrayRef patArr = CFArrayCreate(kCFAllocatorDefault, (const void **)patterns,
                                    3, &kCFTypeArrayCallBacks);
  Boolean keysOk = false;
  if (keyArr != NULL) {
    keysOk = SCDynamicStoreSetNotificationKeys(store, keyArr, patArr);
    CFRelease(keyArr);
  }
  if (patArr != NULL) {
    CFRelease(patArr);
  }
  CFRunLoopSourceRef rls =
      keysOk ? SCDynamicStoreCreateRunLoopSource(kCFAllocatorDefault, store, 0)
             : NULL;
  if (rls == NULL) {
    CFRelease(store);
    pthread_mutex_lock(&g_nw_mu);
    g_nw_init_ok = 0;
    g_nw_ready = 1;
    pthread_cond_signal(&g_nw_cv);
    pthread_mutex_unlock(&g_nw_mu);
    return NULL;
  }

  CFRunLoopRef loop = CFRunLoopGetCurrent();
  CFRetain(loop);
  CFRunLoopAddSource(loop, rls, kCFRunLoopDefaultMode);

  pthread_mutex_lock(&g_nw_mu);
  g_nw_store = store;
  g_nw_rls = rls;
  g_nw_loop = loop;
  g_nw_init_ok = 1;
  g_nw_ready = 1;
  pthread_cond_signal(&g_nw_cv);
  pthread_mutex_unlock(&g_nw_mu);

  CFRunLoopRun();

  pthread_mutex_lock(&g_nw_mu);
  if (g_nw_rls != NULL) {
    CFRunLoopRemoveSource(loop, g_nw_rls, kCFRunLoopDefaultMode);
    CFRelease(g_nw_rls);
    g_nw_rls = NULL;
  }
  if (g_nw_store != NULL) {
    CFRelease(g_nw_store);
    g_nw_store = NULL;
  }
  if (g_nw_loop != NULL) {
    CFRelease(g_nw_loop);
    g_nw_loop = NULL;
  }
  pthread_mutex_unlock(&g_nw_mu);
  return NULL;
}

int32_t dr_netwatch_start(void) {
  pthread_mutex_lock(&g_nw_mu);
  if (g_nw_started) {
    int ok = g_nw_init_ok;
    pthread_mutex_unlock(&g_nw_mu);
    return ok ? 0 : -1;
  }
  g_nw_ready = 0;
  g_nw_init_ok = 0;
  if (pthread_create(&g_nw_thread, NULL, netwatch_thread_main, NULL) != 0) {
    pthread_mutex_unlock(&g_nw_mu);
    return -1;
  }
  while (!g_nw_ready) {
    pthread_cond_wait(&g_nw_cv, &g_nw_mu);
  }
  int ok = g_nw_init_ok;
  if (ok) {
    g_nw_started = 1;
  }
  pthread_mutex_unlock(&g_nw_mu);
  if (!ok) {
    pthread_join(g_nw_thread, NULL);
    return -1;
  }
  return 0;
}

void dr_netwatch_stop(void) {
  pthread_mutex_lock(&g_nw_mu);
  if (!g_nw_started) {
    pthread_mutex_unlock(&g_nw_mu);
    return;
  }
  CFRunLoopRef loop = g_nw_loop;
  g_nw_started = 0;
  pthread_mutex_unlock(&g_nw_mu);

  if (loop != NULL) {
    CFRunLoopStop(loop);
  }
  pthread_join(g_nw_thread, NULL);
}

/* --- proc_pidinfo socket scanner --- */

int32_t dr_scan_sockets(dr_sock_endpoint_t *out, int32_t max_out,
                        int32_t *out_count) {
  if (out == NULL || max_out <= 0 || out_count == NULL) {
    return -1;
  }
  *out_count = 0;

  int bytes_needed = proc_listallpids(NULL, 0);
  if (bytes_needed <= 0) {
    return -1;
  }
  int cap_pids = bytes_needed + 128;
  pid_t *pids = (pid_t *)calloc((size_t)cap_pids, sizeof(pid_t));
  if (pids == NULL) {
    return -1;
  }
  int pid_count = proc_listallpids(pids, cap_pids * (int)sizeof(pid_t));
  if (pid_count <= 0) {
    free(pids);
    return -1;
  }
  if (pid_count > cap_pids) {
    pid_count = cap_pids;
  }

  int32_t written = 0;
  int fd_cap = 256;
  struct proc_fdinfo *fds =
      (struct proc_fdinfo *)calloc((size_t)fd_cap, sizeof(struct proc_fdinfo));
  if (fds == NULL) {
    free(pids);
    return -1;
  }

  for (int i = 0; i < pid_count && written < max_out; i++) {
    pid_t pid = pids[i];
    if (pid <= 0) {
      continue;
    }
    int fd_bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (fd_bytes <= 0) {
      continue;
    }
    int n_est = fd_bytes / (int)sizeof(struct proc_fdinfo) + 16;
    if (n_est > fd_cap) {
      struct proc_fdinfo *nfds = (struct proc_fdinfo *)realloc(
          fds, (size_t)n_est * sizeof(struct proc_fdinfo));
      if (nfds == NULL) {
        continue;
      }
      fds = nfds;
      fd_cap = n_est;
    }
    int got_bytes =
        proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, fd_cap * (int)sizeof(struct proc_fdinfo));
    if (got_bytes <= 0) {
      continue;
    }
    int nfds = got_bytes / (int)sizeof(struct proc_fdinfo);

    char pname[64];
    memset(pname, 0, sizeof(pname));
    (void)proc_name(pid, pname, sizeof(pname));

    for (int j = 0; j < nfds && written < max_out; j++) {
      if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) {
        continue;
      }
      struct socket_fdinfo si;
      memset(&si, 0, sizeof(si));
      int sret = proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &si,
                                (int)sizeof(si));
      if (sret != (int)sizeof(si)) {
        continue;
      }
      if (si.psi.soi_kind != SOCKINFO_TCP && si.psi.soi_kind != SOCKINFO_IN) {
        continue;
      }

      const struct in_sockinfo *ini = NULL;
      uint8_t proto = 0;
      uint8_t is_listen = 0;
      if (si.psi.soi_kind == SOCKINFO_TCP) {
        ini = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
        proto = IPPROTO_TCP;
        if (si.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN) {
          is_listen = 1;
        }
      } else {
        ini = &si.psi.soi_proto.pri_in;
        proto = (uint8_t)si.psi.soi_protocol;
      }

      uint8_t family = 0;
      if (ini->insi_vflag & INI_IPV4) {
        family = AF_INET;
      } else if (ini->insi_vflag & INI_IPV6) {
        family = AF_INET6;
      } else {
        continue;
      }

      dr_sock_endpoint_t *ep = &out[written++];
      memset(ep, 0, sizeof(*ep));
      ep->pid = (int32_t)pid;
      ep->family = family;
      ep->proto = proto;
      ep->local_port = ntohs((uint16_t)ini->insi_lport);
      ep->remote_port = ntohs((uint16_t)ini->insi_fport);
      ep->is_listen = is_listen;
      memcpy(ep->proc_name, pname, sizeof(ep->proc_name));
      if (family == AF_INET) {
        memcpy(ep->remote_addr, &ini->insi_faddr.ina_46.i46a_addr4, 4);
      } else {
        memcpy(ep->remote_addr, &ini->insi_faddr.ina_6, 16);
      }
    }
  }

  free(fds);
  free(pids);
  *out_count = written;
  return 0;
}

int32_t dr_find_process_by_name_substr(const char *substr) {
  if (substr == NULL || substr[0] == '\0') {
    return 0;
  }
  int bytes_needed = proc_listallpids(NULL, 0);
  if (bytes_needed <= 0) {
    return 0;
  }
  int cap_pids = bytes_needed + 64;
  pid_t *pids = (pid_t *)calloc((size_t)cap_pids, sizeof(pid_t));
  if (pids == NULL) {
    return 0;
  }
  int pid_count = proc_listallpids(pids, cap_pids * (int)sizeof(pid_t));
  if (pid_count > cap_pids) {
    pid_count = cap_pids;
  }
  int32_t found = 0;
  for (int i = 0; i < pid_count; i++) {
    if (pids[i] <= 0) {
      continue;
    }
    char name[256];
    memset(name, 0, sizeof(name));
    if (proc_name(pids[i], name, sizeof(name)) > 0) {
      if (strcasestr(name, substr) != NULL) {
        found = 1;
        break;
      }
    }
    char path[PROC_PIDPATHINFO_MAXSIZE];
    memset(path, 0, sizeof(path));
    if (proc_pidpath(pids[i], path, sizeof(path)) > 0) {
      if (strcasestr(path, substr) != NULL) {
        found = 1;
        break;
      }
    }
  }
  free(pids);
  return found;
}

int32_t dr_list_processes(dr_proc_info_t *out, int32_t max_out,
                          int32_t *out_count) {
  if (out == NULL || max_out <= 0 || out_count == NULL) {
    return -1;
  }
  *out_count = 0;

  int bytes_needed = proc_listallpids(NULL, 0);
  if (bytes_needed <= 0) {
    return -1;
  }
  int cap_pids = bytes_needed + 128;
  pid_t *pids = (pid_t *)calloc((size_t)cap_pids, sizeof(pid_t));
  if (pids == NULL) {
    return -1;
  }
  int pid_count = proc_listallpids(pids, cap_pids * (int)sizeof(pid_t));
  if (pid_count <= 0) {
    free(pids);
    return -1;
  }
  if (pid_count > cap_pids) {
    pid_count = cap_pids;
  }

  int32_t written = 0;
  char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
  for (int i = 0; i < pid_count && written < max_out; i++) {
    pid_t pid = pids[i];
    if (pid <= 0) {
      continue;
    }
    dr_proc_info_t *info = &out[written];
    memset(info, 0, sizeof(*info));
    info->pid = (int32_t)pid;
    (void)proc_name(pid, info->proc_name, sizeof(info->proc_name));
    memset(pathbuf, 0, sizeof(pathbuf));
    if (proc_pidpath(pid, pathbuf, sizeof(pathbuf)) > 0) {
      strlcpy(info->proc_path, pathbuf, sizeof(info->proc_path));
    }
    written++;
  }

  free(pids);
  *out_count = written;
  return 0;
}

static bool dr_is_v4_mapped_v6(const uint8_t b[16]) {
  static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  return memcmp(b, prefix, 12) == 0;
}

static bool dr_is_all_zero(const uint8_t *b, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (b[i] != 0) {
      return false;
    }
  }
  return true;
}

int32_t dr_scan_pid_peers(int32_t pid, const uint8_t phys_ip4[4],
                          int32_t has_phys_ip4, dr_pid_peer_t *out,
                          int32_t max_out, int32_t *out_count) {
  if (pid <= 0 || out == NULL || max_out <= 0 || out_count == NULL) {
    return -1;
  }
  if (has_phys_ip4 != 0 && phys_ip4 == NULL) {
    return -1;
  }
  *out_count = 0;

  int fd_bytes = proc_pidinfo((pid_t)pid, PROC_PIDLISTFDS, 0, NULL, 0);
  if (fd_bytes < 0) {
    return -1;
  }
  if (fd_bytes == 0) {
    return 0;
  }
  int fd_cap = fd_bytes / (int)sizeof(struct proc_fdinfo) + 16;
  if (fd_cap < 32) {
    fd_cap = 32;
  }
  if (fd_cap > 16384) {
    fd_cap = 16384;
  }
  struct proc_fdinfo *fds =
      (struct proc_fdinfo *)calloc((size_t)fd_cap, sizeof(struct proc_fdinfo));
  if (fds == NULL) {
    return -1;
  }
  int got_bytes = proc_pidinfo((pid_t)pid, PROC_PIDLISTFDS, 0, fds,
                               fd_cap * (int)sizeof(struct proc_fdinfo));
  if (got_bytes <= 0) {
    free(fds);
    return 0;
  }
  int nfds = got_bytes / (int)sizeof(struct proc_fdinfo);

  int32_t written = 0;
  for (int j = 0; j < nfds && written < max_out; j++) {
    if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) {
      continue;
    }
    struct socket_fdinfo si;
    memset(&si, 0, sizeof(si));
    int sret = proc_pidfdinfo((pid_t)pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO,
                              &si, (int)sizeof(si));
    if (sret != (int)sizeof(si)) {
      continue;
    }
    if (si.psi.soi_kind != SOCKINFO_TCP && si.psi.soi_kind != SOCKINFO_IN) {
      continue;
    }

    const struct in_sockinfo *ini = NULL;
    uint8_t proto = 0;
    if (si.psi.soi_kind == SOCKINFO_TCP) {
      if (si.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_ESTABLISHED) {
        continue;
      }
      ini = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
      proto = IPPROTO_TCP;
    } else {
      if ((uint8_t)si.psi.soi_protocol != IPPROTO_UDP) {
        continue;
      }
      ini = &si.psi.soi_proto.pri_in;
      proto = IPPROTO_UDP;
    }

    uint16_t rport = ntohs((uint16_t)ini->insi_fport);
    if (rport == 0) {
      continue;
    }

    uint8_t family = 0;
    uint8_t raddr[16];
    memset(raddr, 0, sizeof(raddr));
    if (ini->insi_vflag & INI_IPV4) {
      uint8_t r4[4];
      memcpy(r4, &ini->insi_faddr.ina_46.i46a_addr4.s_addr, 4);
      if (dr_is_all_zero(r4, 4)) {
        continue;
      }
      if (has_phys_ip4 != 0) {
        uint8_t l4[4];
        memcpy(l4, &ini->insi_laddr.ina_46.i46a_addr4.s_addr, 4);
        if (memcmp(l4, phys_ip4, 4) != 0) {
          continue;
        }
      }
      family = AF_INET;
      memcpy(raddr, r4, 4);
    } else if (ini->insi_vflag & INI_IPV6) {
      uint8_t r6[16];
      memcpy(r6, &ini->insi_faddr.ina_6, 16);
      if (dr_is_all_zero(r6, 16)) {
        continue;
      }
      if (has_phys_ip4 != 0 && dr_is_v4_mapped_v6(r6)) {
        uint8_t l6[16];
        memcpy(l6, &ini->insi_laddr.ina_6, 16);
        if (!dr_is_v4_mapped_v6(l6) || memcmp(l6 + 12, phys_ip4, 4) != 0) {
          continue;
        }
      }
      family = AF_INET6;
      memcpy(raddr, r6, 16);
    } else {
      continue;
    }

    dr_pid_peer_t *ep = &out[written++];
    memset(ep, 0, sizeof(*ep));
    ep->family = family;
    ep->proto = proto;
    ep->remote_port = rport;
    memcpy(ep->remote_addr, raddr, 16);
  }

  free(fds);
  *out_count = written;
  return 0;
}

int32_t dr_get_process_identity(int32_t pid, dr_proc_identity_t *out) {
  if (pid <= 0 || out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  struct proc_bsdinfo binfo;
  memset(&binfo, 0, sizeof(binfo));
  int ret = proc_pidinfo((pid_t)pid, PROC_PIDTBSDINFO, 0, &binfo,
                         (int)sizeof(binfo));
  if (ret != (int)sizeof(binfo)) {
    return -1;
  }
  out->pid = pid;
  out->start_tvsec = (uint64_t)binfo.pbi_start_tvsec;
  out->start_tvusec = (uint64_t)binfo.pbi_start_tvusec;
  if (out->start_tvsec == 0 && out->start_tvusec == 0) {
    return -1;
  }
  (void)proc_name((pid_t)pid, out->proc_name, sizeof(out->proc_name));
  char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
  memset(pathbuf, 0, sizeof(pathbuf));
  if (proc_pidpath((pid_t)pid, pathbuf, sizeof(pathbuf)) > 0) {
    strlcpy(out->proc_path, pathbuf, sizeof(out->proc_path));
  }
  return 0;
}

int32_t dr_pid_owns_socket(int32_t pid, uint64_t start_tvsec,
                           uint64_t start_tvusec, uint8_t proto,
                           uint16_t lport, uint8_t raddr_family,
                           const uint8_t *raddr, uint16_t rport) {
  if (pid <= 0 || (start_tvsec == 0 && start_tvusec == 0)) {
    return 0;
  }
  if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) {
    return 0;
  }

  /* Verify process start timestamp first to defeat PID reuse. */
  struct proc_bsdinfo binfo;
  memset(&binfo, 0, sizeof(binfo));
  int bret = proc_pidinfo((pid_t)pid, PROC_PIDTBSDINFO, 0, &binfo,
                          (int)sizeof(binfo));
  if (bret != (int)sizeof(binfo)) {
    return 0;
  }
  if ((uint64_t)binfo.pbi_start_tvsec != start_tvsec ||
      (uint64_t)binfo.pbi_start_tvusec != start_tvusec) {
    return 0;
  }

  bool has_raddr = false;
  bool req_is_v4 = false;
  uint8_t req_v4[4] = {0, 0, 0, 0};
  uint8_t req_v6[16];
  memset(req_v6, 0, sizeof(req_v6));
  if (raddr != NULL && rport != 0) {
    if (raddr_family == AF_INET) {
      memcpy(req_v4, raddr, 4);
      has_raddr = true;
      req_is_v4 = true;
    } else if (raddr_family == AF_INET6) {
      memcpy(req_v6, raddr, 16);
      has_raddr = true;
      if (dr_is_v4_mapped_v6(req_v6)) {
        memcpy(req_v4, req_v6 + 12, 4);
        req_is_v4 = true;
      }
    } else {
      return 0;
    }
  }

  int fd_bytes = proc_pidinfo((pid_t)pid, PROC_PIDLISTFDS, 0, NULL, 0);
  if (fd_bytes <= 0) {
    return 0;
  }
  int fd_cap = fd_bytes / (int)sizeof(struct proc_fdinfo) + 16;
  if (fd_cap < 32) {
    fd_cap = 32;
  }
  if (fd_cap > 16384) {
    fd_cap = 16384;
  }
  struct proc_fdinfo *fds =
      (struct proc_fdinfo *)calloc((size_t)fd_cap, sizeof(struct proc_fdinfo));
  if (fds == NULL) {
    return 0;
  }
  int got_bytes = proc_pidinfo((pid_t)pid, PROC_PIDLISTFDS, 0, fds,
                               fd_cap * (int)sizeof(struct proc_fdinfo));
  if (got_bytes <= 0) {
    free(fds);
    return 0;
  }
  int nfds = got_bytes / (int)sizeof(struct proc_fdinfo);

  int32_t matched = 0;
  for (int j = 0; j < nfds; j++) {
    if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) {
      continue;
    }
    struct socket_fdinfo si;
    memset(&si, 0, sizeof(si));
    int sret = proc_pidfdinfo((pid_t)pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO,
                              &si, (int)sizeof(si));
    if (sret != (int)sizeof(si)) {
      continue;
    }
    if (si.psi.soi_kind != SOCKINFO_TCP && si.psi.soi_kind != SOCKINFO_IN) {
      continue;
    }

    const struct in_sockinfo *ini = NULL;
    uint8_t sproto = 0;
    if (si.psi.soi_kind == SOCKINFO_TCP) {
      if (si.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN) {
        continue;
      }
      ini = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
      sproto = IPPROTO_TCP;
    } else {
      ini = &si.psi.soi_proto.pri_in;
      sproto = (uint8_t)si.psi.soi_protocol;
    }
    if (sproto != proto) {
      continue;
    }
    uint16_t sock_lport = ntohs((uint16_t)ini->insi_lport);
    if (sock_lport != lport) {
      continue;
    }

    /* Wildcard/remote-agnostic check */
    if (!has_raddr) {
      matched = 1;
      break;
    }

    uint16_t sock_fport = ntohs((uint16_t)ini->insi_fport);
    bool sock_is_v4 = false;
    bool sock_unspec = false;
    uint8_t sock_v4[4] = {0, 0, 0, 0};
    uint8_t sock_v6[16];
    memset(sock_v6, 0, sizeof(sock_v6));

    if (ini->insi_vflag & INI_IPV4) {
      memcpy(sock_v4, &ini->insi_faddr.ina_46.i46a_addr4, 4);
      sock_is_v4 = true;
      sock_unspec = dr_is_all_zero(sock_v4, 4);
    } else if (ini->insi_vflag & INI_IPV6) {
      memcpy(sock_v6, &ini->insi_faddr.ina_6, 16);
      if (dr_is_v4_mapped_v6(sock_v6)) {
        memcpy(sock_v4, sock_v6 + 12, 4);
        sock_is_v4 = true;
        sock_unspec = dr_is_all_zero(sock_v4, 4);
      } else {
        sock_unspec = dr_is_all_zero(sock_v6, 16);
      }
    } else {
      continue;
    }

    /* Unconnected bound UDP socket (0.0.0.0:0 or [::]:0) can emit to any peer. */
    if (proto == IPPROTO_UDP && sock_fport == 0 && sock_unspec) {
      matched = 1;
      break;
    }

    if (sock_fport != rport) {
      continue;
    }
    if (sock_unspec) {
      matched = 1;
      break;
    }
    if (req_is_v4 && sock_is_v4 && memcmp(req_v4, sock_v4, 4) == 0) {
      matched = 1;
      break;
    }
    if (!req_is_v4 && !sock_is_v4 && memcmp(req_v6, sock_v6, 16) == 0) {
      matched = 1;
      break;
    }
  }

  free(fds);
  return matched;
}

int32_t dr_match_socket_batch(const dr_pid_candidate_t *cands,
                              int32_t cand_count, uint8_t family,
                              uint8_t proto, uint16_t lport,
                              const uint8_t *raddr, uint16_t rport,
                              int32_t *out_matched_idx) {
  if (out_matched_idx == NULL || cand_count < 0) {
    return -1;
  }
  *out_matched_idx = -1;
  if (cand_count == 0) {
    return 0;
  }
  if (cands == NULL) {
    return -1;
  }
  if (family != AF_INET && family != AF_INET6) {
    return -1;
  }
  if (proto != IPPROTO_TCP && proto != IPPROTO_UDP &&
      proto != IPPROTO_ICMP && proto != IPPROTO_ICMPV6) {
    return -1;
  }

  bool is_icmp = (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6);
  bool has_raddr = false;
  bool req_is_v4 = false;
  uint8_t req_v4[4] = {0, 0, 0, 0};
  uint8_t req_v6[16];
  memset(req_v6, 0, sizeof(req_v6));

  if (raddr != NULL && (is_icmp || rport != 0)) {
    if (family == AF_INET) {
      memcpy(req_v4, raddr, 4);
      if (!dr_is_all_zero(req_v4, 4)) {
        has_raddr = true;
        req_is_v4 = true;
      }
    } else {
      memcpy(req_v6, raddr, 16);
      if (dr_is_v4_mapped_v6(req_v6)) {
        memcpy(req_v4, req_v6 + 12, 4);
        if (!dr_is_all_zero(req_v4, 4)) {
          has_raddr = true;
          req_is_v4 = true;
        }
      } else if (!dr_is_all_zero(req_v6, 16)) {
        has_raddr = true;
      }
    }
  }

  bool allow_udp_unconn =
      (proto == IPPROTO_UDP && lport != 5353 && lport != 1900);
  int32_t unconn_match_idx = -1;

  int fd_cap = 256;
  struct proc_fdinfo *fds =
      (struct proc_fdinfo *)malloc((size_t)fd_cap * sizeof(struct proc_fdinfo));
  if (fds == NULL) {
    return -1;
  }

  for (int32_t i = 0; i < cand_count; i++) {
    int32_t pid = cands[i].pid;
    uint64_t start_tvsec = cands[i].start_tvsec;
    uint64_t start_tvusec = cands[i].start_tvusec;
    if (pid <= 0 || (start_tvsec == 0 && start_tvusec == 0)) {
      continue;
    }

    struct proc_bsdinfo binfo;
    memset(&binfo, 0, sizeof(binfo));
    int bret = proc_pidinfo((pid_t)pid, PROC_PIDTBSDINFO, 0, &binfo,
                            (int)sizeof(binfo));
    if (bret != (int)sizeof(binfo)) {
      continue;
    }
    if ((uint64_t)binfo.pbi_start_tvsec != start_tvsec ||
        (uint64_t)binfo.pbi_start_tvusec != start_tvusec) {
      continue;
    }

    int fd_bytes = proc_pidinfo((pid_t)pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (fd_bytes <= 0) {
      continue;
    }
    int need_cap = fd_bytes / (int)sizeof(struct proc_fdinfo) + 16;
    if (need_cap > 16384) {
      need_cap = 16384;
    }
    if (need_cap > fd_cap) {
      struct proc_fdinfo *nfds = (struct proc_fdinfo *)realloc(
          fds, (size_t)need_cap * sizeof(struct proc_fdinfo));
      if (nfds == NULL) {
        continue;
      }
      fds = nfds;
      fd_cap = need_cap;
    }
    int got_bytes = proc_pidinfo((pid_t)pid, PROC_PIDLISTFDS, 0, fds,
                                 fd_cap * (int)sizeof(struct proc_fdinfo));
    if (got_bytes <= 0) {
      continue;
    }
    int nfds = got_bytes / (int)sizeof(struct proc_fdinfo);

    for (int j = 0; j < nfds; j++) {
      if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) {
        continue;
      }
      struct socket_fdinfo si;
      memset(&si, 0, sizeof(si));
      int sret = proc_pidfdinfo((pid_t)pid, fds[j].proc_fd,
                                PROC_PIDFDSOCKETINFO, &si, (int)sizeof(si));
      if (sret != (int)sizeof(si)) {
        continue;
      }
      if (si.psi.soi_kind != SOCKINFO_TCP && si.psi.soi_kind != SOCKINFO_IN) {
        continue;
      }

      const struct in_sockinfo *ini = NULL;
      uint8_t sproto = 0;
      if (si.psi.soi_kind == SOCKINFO_TCP) {
        if (proto != IPPROTO_TCP) {
          continue;
        }
        if (si.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN) {
          continue;
        }
        ini = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
        sproto = IPPROTO_TCP;
      } else {
        ini = &si.psi.soi_proto.pri_in;
        sproto = (uint8_t)si.psi.soi_protocol;
        if (is_icmp) {
          if (sproto != IPPROTO_ICMP && sproto != IPPROTO_ICMPV6) {
            continue;
          }
          if (proto == IPPROTO_ICMP && sproto != IPPROTO_ICMP &&
              !(family == AF_INET6 && sproto == IPPROTO_ICMPV6)) {
            continue;
          }
          if (proto == IPPROTO_ICMPV6 && sproto != IPPROTO_ICMPV6) {
            continue;
          }
        } else if (sproto != proto) {
          continue;
        }
      }

      uint16_t sock_lport = ntohs((uint16_t)ini->insi_lport);
      if (is_icmp) {
        if (lport != 0 && sock_lport != 0 && sock_lport != lport) {
          continue;
        }
        free(fds);
        *out_matched_idx = i;
        return 1;
      }

      if (sock_lport != lport) {
        continue;
      }

      if (!has_raddr) {
        free(fds);
        *out_matched_idx = i;
        return 1;
      }

      uint16_t sock_fport = ntohs((uint16_t)ini->insi_fport);
      bool sock_is_v4 = false;
      bool sock_unspec = false;
      uint8_t sock_v4[4] = {0, 0, 0, 0};
      uint8_t sock_v6[16];
      memset(sock_v6, 0, sizeof(sock_v6));

      if (ini->insi_vflag & INI_IPV4) {
        memcpy(sock_v4, &ini->insi_faddr.ina_46.i46a_addr4, 4);
        sock_is_v4 = true;
        sock_unspec = dr_is_all_zero(sock_v4, 4);
      } else if (ini->insi_vflag & INI_IPV6) {
        memcpy(sock_v6, &ini->insi_faddr.ina_6, 16);
        if (dr_is_v4_mapped_v6(sock_v6)) {
          memcpy(sock_v4, sock_v6 + 12, 4);
          sock_is_v4 = true;
          sock_unspec = dr_is_all_zero(sock_v4, 4);
        } else {
          sock_unspec = dr_is_all_zero(sock_v6, 16);
        }
      } else {
        continue;
      }

      if (proto == IPPROTO_UDP && sock_fport == 0 && sock_unspec) {
        if (allow_udp_unconn && unconn_match_idx < 0) {
          unconn_match_idx = i;
        }
        continue;
      }

      if (sock_fport != rport) {
        continue;
      }
      if (sock_unspec) {
        free(fds);
        *out_matched_idx = i;
        return 1;
      }
      if (req_is_v4 && sock_is_v4 && memcmp(req_v4, sock_v4, 4) == 0) {
        free(fds);
        *out_matched_idx = i;
        return 1;
      }
      if (!req_is_v4 && !sock_is_v4 && memcmp(req_v6, sock_v6, 16) == 0) {
        free(fds);
        *out_matched_idx = i;
        return 1;
      }
    }
  }

  free(fds);
  if (unconn_match_idx >= 0) {
    *out_matched_idx = unconn_match_idx;
    return 1;
  }
  return 0;
}

int32_t dr_list_all_pids(int32_t *out_pids, int32_t max_out,
                         int32_t *out_count) {
  if (out_pids == NULL || max_out <= 0 || out_count == NULL) {
    return -1;
  }
  *out_count = 0;
  int ret = proc_listallpids(out_pids, max_out * (int)sizeof(pid_t));
  if (ret <= 0) {
    return -1;
  }
  if (ret > max_out) {
    ret = max_out;
  }
  *out_count = ret;
  return 0;
}

int32_t dr_get_pid_path(int32_t pid, char *out_buf, size_t out_len) {
  if (pid <= 0 || out_buf == NULL || out_len == 0) {
    return -1;
  }
  out_buf[0] = '\0';
  char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
  memset(pathbuf, 0, sizeof(pathbuf));
  int ret = proc_pidpath((pid_t)pid, pathbuf, sizeof(pathbuf));
  if (ret <= 0) {
    return -1;
  }
  strlcpy(out_buf, pathbuf, out_len);
  return 0;
}

int32_t dr_has_socket_fd(int32_t pid) {
  if (pid <= 0) {
    return 0;
  }
  int fd_bytes = proc_pidinfo((pid_t)pid, PROC_PIDLISTFDS, 0, NULL, 0);
  if (fd_bytes <= 0) {
    return 0;
  }
  int fd_cap = fd_bytes / (int)sizeof(struct proc_fdinfo) + 16;
  if (fd_cap < 16) {
    fd_cap = 16;
  }
  if (fd_cap > 4096) {
    fd_cap = 4096;
  }
  struct proc_fdinfo *fds =
      (struct proc_fdinfo *)malloc((size_t)fd_cap * sizeof(struct proc_fdinfo));
  if (fds == NULL) {
    return 0;
  }
  int got_bytes = proc_pidinfo((pid_t)pid, PROC_PIDLISTFDS, 0, fds,
                               fd_cap * (int)sizeof(struct proc_fdinfo));
  int32_t found = 0;
  if (got_bytes > 0) {
    int nfds = got_bytes / (int)sizeof(struct proc_fdinfo);
    for (int i = 0; i < nfds; i++) {
      if (fds[i].proc_fdtype == PROX_FDTYPE_SOCKET) {
        found = 1;
        break;
      }
    }
  }
  free(fds);
  return found;
}

int32_t dr_realpath_nofollow(const char *path, char *out, size_t out_len) {
  if (path == NULL || path[0] == '\0' || path[0] != '/' || out == NULL ||
      out_len == 0) {
    return DR_PATH_ERR_INVALID;
  }
  out[0] = '\0';

  struct stat lst;
  if (lstat(path, &lst) != 0) {
    if (errno == ENOENT || errno == ENOTDIR) {
      return DR_PATH_ERR_MISSING;
    }
    if (errno == ELOOP) {
      return DR_PATH_ERR_SYMLINK;
    }
    return DR_PATH_ERR_RESOLVE;
  }
  if (S_ISLNK(lst.st_mode)) {
    return DR_PATH_ERR_SYMLINK;
  }
  if (!S_ISREG(lst.st_mode) && !S_ISDIR(lst.st_mode)) {
    return DR_PATH_ERR_INVALID;
  }

  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    if (errno == ELOOP) {
      return DR_PATH_ERR_SYMLINK;
    }
    if (errno == ENOENT || errno == ENOTDIR) {
      return DR_PATH_ERR_MISSING;
    }
    return DR_PATH_ERR_RESOLVE;
  }

  struct stat fst;
  int sret = fstat(fd, &fst);
  if (sret != 0) {
    close(fd);
    return DR_PATH_ERR_RESOLVE;
  }
  if (!S_ISREG(fst.st_mode) && !S_ISDIR(fst.st_mode)) {
    close(fd);
    return DR_PATH_ERR_INVALID;
  }
  if ((fst.st_mode & S_IWOTH) != 0) {
    close(fd);
    return DR_PATH_ERR_WRITABLE;
  }

  char resolved[PATH_MAX];
  if (fcntl(fd, F_GETPATH, resolved) != 0) {
    close(fd);
    return DR_PATH_ERR_RESOLVE;
  }
  close(fd);
  if (strlen(resolved) + 1 > out_len) {
    return DR_PATH_ERR_RESOLVE;
  }
  strlcpy(out, resolved, out_len);
  return DR_PATH_OK;
}

/* --- Ephemeral SCDynamicStore DNS --- */

static pthread_mutex_t g_dns_mu = PTHREAD_MUTEX_INITIALIZER;
static SCDynamicStoreRef g_dns_store = NULL;

int32_t dr_dns_set_ephemeral(const char *key, const char *dns_ip) {
  if (key == NULL || dns_ip == NULL) {
    return -1;
  }
  pthread_mutex_lock(&g_dns_mu);
  if (g_dns_store == NULL) {
    g_dns_store =
        SCDynamicStoreCreate(kCFAllocatorDefault, CFSTR("co.directroute.daemon"),
                             NULL, NULL);
    if (g_dns_store == NULL) {
      pthread_mutex_unlock(&g_dns_mu);
      return -1;
    }
  }

  CFStringRef cfKey =
      CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
  CFStringRef cfIP = CFStringCreateWithCString(kCFAllocatorDefault, dns_ip,
                                               kCFStringEncodingUTF8);
  if (cfKey == NULL || cfIP == NULL) {
    if (cfKey)
      CFRelease(cfKey);
    if (cfIP)
      CFRelease(cfIP);
    pthread_mutex_unlock(&g_dns_mu);
    return -1;
  }

  CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
      kCFAllocatorDefault, 4, &kCFTypeDictionaryKeyCallBacks,
      &kCFTypeDictionaryValueCallBacks);
  CFArrayRef servers = CFArrayCreate(kCFAllocatorDefault, (const void **)&cfIP,
                                     1, &kCFTypeArrayCallBacks);
  CFStringRef emptyMatch = CFSTR("");
  CFArrayRef matchDomains = CFArrayCreate(
      kCFAllocatorDefault, (const void **)&emptyMatch, 1, &kCFTypeArrayCallBacks);
  int orderVal = 1;
  CFNumberRef orderNum =
      CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &orderVal);
  CFArrayRef matchOrders = CFArrayCreate(
      kCFAllocatorDefault, (const void **)&orderNum, 1, &kCFTypeArrayCallBacks);

  CFDictionarySetValue(dict, kSCPropNetDNSServerAddresses, servers);
  CFDictionarySetValue(dict, kSCPropNetDNSSupplementalMatchDomains,
                       matchDomains);
  CFDictionarySetValue(dict, kSCPropNetDNSSupplementalMatchOrders, matchOrders);
  CFDictionarySetValue(dict, kSCPropNetDNSSearchOrder, orderNum);

  /* Remove any stale entry before adding temporary session key */
  (void)SCDynamicStoreRemoveValue(g_dns_store, cfKey);
  Boolean ok = SCDynamicStoreAddTemporaryValue(g_dns_store, cfKey, dict);

  CFRelease(matchOrders);
  CFRelease(orderNum);
  CFRelease(matchDomains);
  CFRelease(servers);
  CFRelease(dict);
  CFRelease(cfIP);
  CFRelease(cfKey);
  pthread_mutex_unlock(&g_dns_mu);
  return ok ? 0 : -1;
}

int32_t dr_dns_clear_ephemeral(const char *key) {
  pthread_mutex_lock(&g_dns_mu);
  if (g_dns_store != NULL && key != NULL) {
    CFStringRef cfKey = CFStringCreateWithCString(kCFAllocatorDefault, key,
                                                kCFStringEncodingUTF8);
    if (cfKey != NULL) {
      (void)SCDynamicStoreRemoveValue(g_dns_store, cfKey);
      CFRelease(cfKey);
    }
    CFRelease(g_dns_store);
    g_dns_store = NULL;
  }
  pthread_mutex_unlock(&g_dns_mu);
  return 0;
}

static bool dict_matches_ifname(CFDictionaryRef dict, CFStringRef target_if) {
  if (dict == NULL || CFGetTypeID(dict) != CFDictionaryGetTypeID()) {
    return false;
  }
  CFStringRef ifVal =
      (CFStringRef)CFDictionaryGetValue(dict, kSCPropInterfaceName);
  if (ifVal == NULL || CFGetTypeID(ifVal) != CFStringGetTypeID()) {
    return false;
  }
  return CFStringCompare(ifVal, target_if, 0) == kCFCompareEqualTo;
}

static void append_dns_addrs_from_dict(CFDictionaryRef dnsDict, char *out_buf,
                                       size_t out_len, size_t *used,
                                       int32_t *count) {
  if (dnsDict == NULL || CFGetTypeID(dnsDict) != CFDictionaryGetTypeID()) {
    return;
  }
  CFArrayRef addrs = (CFArrayRef)CFDictionaryGetValue(
      dnsDict, kSCPropNetDNSServerAddresses);
  if (addrs == NULL || CFGetTypeID(addrs) != CFArrayGetTypeID()) {
    return;
  }
  CFIndex naddrs = CFArrayGetCount(addrs);
  for (CFIndex j = 0; j < naddrs; j++) {
    CFStringRef ipStr = (CFStringRef)CFArrayGetValueAtIndex(addrs, j);
    if (ipStr == NULL || CFGetTypeID(ipStr) != CFStringGetTypeID()) {
      continue;
    }
    char ipBuf[64];
    if (!CFStringGetCString(ipStr, ipBuf, sizeof(ipBuf),
                            kCFStringEncodingUTF8)) {
      continue;
    }
    size_t ilen = strlen(ipBuf);
    if (ilen == 0 || *used + ilen + 2 > out_len) {
      continue;
    }
    memcpy(out_buf + *used, ipBuf, ilen);
    *used += ilen;
    out_buf[(*used)++] = '\n';
    out_buf[*used] = '\0';
    (*count)++;
  }
}

int32_t dr_dns_get_interface_servers(const char *ifname, char *out_buf,
                                     size_t out_len) {
  if (ifname == NULL || ifname[0] == '\0' || out_buf == NULL || out_len == 0) {
    return -1;
  }
  out_buf[0] = '\0';

  SCDynamicStoreRef store = SCDynamicStoreCreate(
      kCFAllocatorDefault, CFSTR("co.directroute.dnsread"), NULL, NULL);
  if (store == NULL) {
    return -1;
  }
  CFStringRef cfTargetIf =
      CFStringCreateWithCString(kCFAllocatorDefault, ifname, kCFStringEncodingUTF8);
  if (cfTargetIf == NULL) {
    CFRelease(store);
    return -1;
  }

  CFArrayRef keys = SCDynamicStoreCopyKeyList(
      store, CFSTR("State:/Network/Service/[^/]+/DNS"));
  if (keys == NULL) {
    CFRelease(cfTargetIf);
    CFRelease(store);
    return 0;
  }

  int32_t count = 0;
  size_t used = 0;
  CFIndex nkeys = CFArrayGetCount(keys);
  for (CFIndex i = 0; i < nkeys; i++) {
    CFStringRef dnsKey = (CFStringRef)CFArrayGetValueAtIndex(keys, i);
    if (dnsKey == NULL || CFGetTypeID(dnsKey) != CFStringGetTypeID()) {
      continue;
    }
    if (CFStringFind(dnsKey, CFSTR("co.directroute.dns"), 0).location !=
        kCFNotFound) {
      continue;
    }

    char keyBuf[256];
    if (!CFStringGetCString(dnsKey, keyBuf, sizeof(keyBuf),
                            kCFStringEncodingUTF8)) {
      continue;
    }
    const char *prefix = "State:/Network/Service/";
    const char *suffix = "/DNS";
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    size_t klen = strlen(keyBuf);
    if (klen <= plen + slen || strncmp(keyBuf, prefix, plen) != 0 ||
        strcmp(keyBuf + klen - slen, suffix) != 0) {
      continue;
    }
    size_t idLen = klen - plen - slen;
    if (idLen == 0 || idLen >= 192) {
      continue;
    }
    char svcID[192];
    memcpy(svcID, keyBuf + plen, idLen);
    svcID[idLen] = '\0';

    CFPropertyListRef dnsVal = SCDynamicStoreCopyValue(store, dnsKey);
    if (dnsVal == NULL) {
      continue;
    }
    if (CFGetTypeID(dnsVal) != CFDictionaryGetTypeID()) {
      CFRelease(dnsVal);
      continue;
    }

    bool matchedIf = dict_matches_ifname((CFDictionaryRef)dnsVal, cfTargetIf);
    const char *subKeys[2] = {"IPv4", "IPv6"};
    for (int s = 0; s < 2 && !matchedIf; s++) {
      char ipKeyBuf[256];
      snprintf(ipKeyBuf, sizeof(ipKeyBuf), "State:/Network/Service/%s/%s",
               svcID, subKeys[s]);
      CFStringRef cfIPKey = CFStringCreateWithCString(
          kCFAllocatorDefault, ipKeyBuf, kCFStringEncodingUTF8);
      if (cfIPKey == NULL) {
        continue;
      }
      CFPropertyListRef ipVal = SCDynamicStoreCopyValue(store, cfIPKey);
      CFRelease(cfIPKey);
      if (ipVal != NULL) {
        matchedIf = dict_matches_ifname((CFDictionaryRef)ipVal, cfTargetIf);
        CFRelease(ipVal);
      }
    }

    if (matchedIf) {
      append_dns_addrs_from_dict((CFDictionaryRef)dnsVal, out_buf, out_len,
                                 &used, &count);
    }
    CFRelease(dnsVal);
  }

  CFRelease(keys);
  CFRelease(cfTargetIf);
  CFRelease(store);
  return count;
}

static bool dict_matches_device_or_ifname(CFDictionaryRef dict,
                                         CFStringRef target_if) {
  if (dict_matches_ifname(dict, target_if)) {
    return true;
  }
  if (dict == NULL || CFGetTypeID(dict) != CFDictionaryGetTypeID()) {
    return false;
  }
  CFStringRef devVal =
      (CFStringRef)CFDictionaryGetValue(dict, CFSTR("DeviceName"));
  if (devVal != NULL && CFGetTypeID(devVal) == CFStringGetTypeID()) {
    if (CFStringCompare(devVal, target_if, 0) == kCFCompareEqualTo) {
      return true;
    }
  }
  return false;
}

int32_t dr_dns_get_setup_servers(const char *ifname_filter, char *out_buf,
                                 size_t out_len) {
  if (out_buf == NULL || out_len == 0) {
    return -1;
  }
  out_buf[0] = '\0';

  SCDynamicStoreRef store = SCDynamicStoreCreate(
      kCFAllocatorDefault, CFSTR("co.directroute.dnssetupread"), NULL, NULL);
  if (store == NULL) {
    return -1;
  }

  CFStringRef cfFilterIf = NULL;
  if (ifname_filter != NULL && ifname_filter[0] != '\0') {
    cfFilterIf = CFStringCreateWithCString(kCFAllocatorDefault, ifname_filter,
                                           kCFStringEncodingUTF8);
  }

  CFArrayRef keys = SCDynamicStoreCopyKeyList(
      store, CFSTR("Setup:/Network/Service/[^/]+/DNS"));
  if (keys == NULL) {
    if (cfFilterIf != NULL) {
      CFRelease(cfFilterIf);
    }
    CFRelease(store);
    return 0;
  }

  int32_t count = 0;
  size_t used = 0;
  CFIndex nkeys = CFArrayGetCount(keys);
  for (CFIndex i = 0; i < nkeys; i++) {
    CFStringRef dnsKey = (CFStringRef)CFArrayGetValueAtIndex(keys, i);
    if (dnsKey == NULL || CFGetTypeID(dnsKey) != CFStringGetTypeID()) {
      continue;
    }
    if (CFStringFind(dnsKey, CFSTR("co.directroute.dns"), 0).location !=
        kCFNotFound) {
      continue;
    }

    CFPropertyListRef dnsVal = SCDynamicStoreCopyValue(store, dnsKey);
    if (dnsVal == NULL) {
      continue;
    }
    if (CFGetTypeID(dnsVal) != CFDictionaryGetTypeID()) {
      CFRelease(dnsVal);
      continue;
    }

    bool include = (cfFilterIf == NULL);
    if (!include) {
      include = dict_matches_device_or_ifname((CFDictionaryRef)dnsVal, cfFilterIf);
    }
    if (!include) {
      char keyBuf[256];
      if (CFStringGetCString(dnsKey, keyBuf, sizeof(keyBuf),
                             kCFStringEncodingUTF8)) {
        const char *prefix = "Setup:/Network/Service/";
        const char *suffix = "/DNS";
        size_t plen = strlen(prefix);
        size_t slen = strlen(suffix);
        size_t klen = strlen(keyBuf);
        if (klen > plen + slen && strncmp(keyBuf, prefix, plen) == 0 &&
            strcmp(keyBuf + klen - slen, suffix) == 0) {
          size_t idLen = klen - plen - slen;
          if (idLen > 0 && idLen < 192) {
            char svcID[192];
            memcpy(svcID, keyBuf + plen, idLen);
            svcID[idLen] = '\0';

            const char *checkPaths[3] = {
                "State:/Network/Service/%s/IPv4",
                "State:/Network/Service/%s/IPv6",
                "Setup:/Network/Service/%s/Interface",
            };
            for (int c = 0; c < 3 && !include; c++) {
              char subKeyBuf[256];
              snprintf(subKeyBuf, sizeof(subKeyBuf), checkPaths[c], svcID);
              CFStringRef cfSubKey = CFStringCreateWithCString(
                  kCFAllocatorDefault, subKeyBuf, kCFStringEncodingUTF8);
              if (cfSubKey == NULL) {
                continue;
              }
              CFPropertyListRef subVal = SCDynamicStoreCopyValue(store, cfSubKey);
              CFRelease(cfSubKey);
              if (subVal != NULL) {
                include = dict_matches_device_or_ifname((CFDictionaryRef)subVal,
                                                        cfFilterIf);
                CFRelease(subVal);
              }
            }
          }
        }
      }
    }

    if (include) {
      append_dns_addrs_from_dict((CFDictionaryRef)dnsVal, out_buf, out_len,
                                 &used, &count);
    }
    CFRelease(dnsVal);
  }

  CFRelease(keys);
  if (cfFilterIf != NULL) {
    CFRelease(cfFilterIf);
  }
  CFRelease(store);
  return count;
}

static bool append_cstr_line(char *out_buf, size_t out_len, size_t *used,
                             const char *line) {
  size_t l = strlen(line);
  if (l == 0 || *used + l + 2 > out_len) {
    return false;
  }
  memcpy(out_buf + *used, line, l);
  *used += l;
  out_buf[(*used)++] = '\n';
  out_buf[*used] = '\0';
  return true;
}

int32_t dr_get_primary_interface(char *out_buf, size_t out_len) {
  if (out_buf == NULL || out_len == 0) {
    return -1;
  }
  out_buf[0] = '\0';
  SCDynamicStoreRef store = SCDynamicStoreCreate(
      kCFAllocatorDefault, CFSTR("co.directroute.primaryif"), NULL, NULL);
  if (store == NULL) {
    return -1;
  }
  CFPropertyListRef val =
      SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv4"));
  int32_t ok = 0;
  if (val != NULL && CFGetTypeID(val) == CFDictionaryGetTypeID()) {
    CFStringRef ifStr = (CFStringRef)CFDictionaryGetValue(
        (CFDictionaryRef)val, kSCDynamicStorePropNetPrimaryInterface);
    if (ifStr != NULL && CFGetTypeID(ifStr) == CFStringGetTypeID()) {
      if (CFStringGetCString(ifStr, out_buf, (CFIndex)out_len,
                             kCFStringEncodingUTF8) &&
          out_buf[0] != '\0') {
        ok = 1;
      }
    }
  }
  if (val != NULL) {
    CFRelease(val);
  }
  CFRelease(store);
  return ok;
}

int32_t dr_get_primary_service(char *out_buf, size_t out_len) {
  if (out_buf == NULL || out_len == 0) {
    return -1;
  }
  out_buf[0] = '\0';
  SCDynamicStoreRef store = SCDynamicStoreCreate(
      kCFAllocatorDefault, CFSTR("co.directroute.primarysvc"), NULL, NULL);
  if (store == NULL) {
    return -1;
  }
  CFPropertyListRef val =
      SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv4"));
  int32_t ok = 0;
  if (val != NULL && CFGetTypeID(val) == CFDictionaryGetTypeID()) {
    CFStringRef svcStr = (CFStringRef)CFDictionaryGetValue(
        (CFDictionaryRef)val, kSCDynamicStorePropNetPrimaryService);
    if (svcStr != NULL && CFGetTypeID(svcStr) == CFStringGetTypeID()) {
      if (CFStringGetCString(svcStr, out_buf, (CFIndex)out_len,
                             kCFStringEncodingUTF8) &&
          out_buf[0] != '\0') {
        ok = 1;
      }
    }
  }
  if (val != NULL) {
    CFRelease(val);
  }
  CFRelease(store);
  return ok;
}

static bool dict_has_openvpn_orig_key(CFDictionaryRef dict) {
  if (dict == NULL || CFGetTypeID(dict) != CFDictionaryGetTypeID()) {
    return false;
  }
  CFIndex n = CFDictionaryGetCount(dict);
  if (n <= 0 || n > 64) {
    return false;
  }
  const void *keys[64];
  CFDictionaryGetKeysAndValues(dict, keys, NULL);
  for (CFIndex i = 0; i < n; i++) {
    CFStringRef k = (CFStringRef)keys[i];
    if (k == NULL || CFGetTypeID(k) != CFStringGetTypeID()) {
      continue;
    }
    if (CFStringHasPrefix(k, CFSTR("OpenVPNConnectOrig"))) {
      return true;
    }
  }
  return false;
}

int32_t dr_dns_get_openvpn_setup_servers(char *out_buf, size_t out_len) {
  if (out_buf == NULL || out_len == 0) {
    return -1;
  }
  out_buf[0] = '\0';
  SCDynamicStoreRef store = SCDynamicStoreCreate(
      kCFAllocatorDefault, CFSTR("co.directroute.ovpndns"), NULL, NULL);
  if (store == NULL) {
    return -1;
  }
  CFArrayRef keys = SCDynamicStoreCopyKeyList(
      store, CFSTR("Setup:/Network/Service/[^/]+/DNS"));
  if (keys == NULL) {
    CFRelease(store);
    return 0;
  }
  int32_t count = 0;
  size_t used = 0;
  CFIndex nkeys = CFArrayGetCount(keys);
  for (CFIndex i = 0; i < nkeys; i++) {
    CFStringRef dnsKey = (CFStringRef)CFArrayGetValueAtIndex(keys, i);
    if (dnsKey == NULL || CFGetTypeID(dnsKey) != CFStringGetTypeID()) {
      continue;
    }
    CFPropertyListRef dnsVal = SCDynamicStoreCopyValue(store, dnsKey);
    if (dnsVal == NULL) {
      continue;
    }
    if (CFGetTypeID(dnsVal) == CFDictionaryGetTypeID() &&
        dict_has_openvpn_orig_key((CFDictionaryRef)dnsVal)) {
      append_dns_addrs_from_dict((CFDictionaryRef)dnsVal, out_buf, out_len,
                                 &used, &count);
    }
    CFRelease(dnsVal);
  }
  CFRelease(keys);
  CFRelease(store);
  return count;
}

int32_t dr_dns_get_global_servers(char *out_buf, size_t out_len,
                                  char *out_cfg_id, size_t out_cfg_len) {
  if (out_buf == NULL || out_len == 0) {
    return -1;
  }
  out_buf[0] = '\0';
  if (out_cfg_id != NULL && out_cfg_len > 0) {
    out_cfg_id[0] = '\0';
  }
  SCDynamicStoreRef store = SCDynamicStoreCreate(
      kCFAllocatorDefault, CFSTR("co.directroute.globaldns"), NULL, NULL);
  if (store == NULL) {
    return -1;
  }
  CFPropertyListRef val =
      SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/DNS"));
  int32_t count = 0;
  size_t used = 0;
  if (val != NULL && CFGetTypeID(val) == CFDictionaryGetTypeID()) {
    CFDictionaryRef d = (CFDictionaryRef)val;
    if (out_cfg_id != NULL && out_cfg_len > 0) {
      CFStringRef cfg =
          (CFStringRef)CFDictionaryGetValue(d, CFSTR("__CONFIGURATION_ID__"));
      if (cfg != NULL && CFGetTypeID(cfg) == CFStringGetTypeID()) {
        (void)CFStringGetCString(cfg, out_cfg_id, (CFIndex)out_cfg_len,
                                 kCFStringEncodingUTF8);
      }
    }
    append_dns_addrs_from_dict(d, out_buf, out_len, &used, &count);
  }
  if (val != NULL) {
    CFRelease(val);
  }
  CFRelease(store);
  return count;
}

int32_t dr_if_traffic_bytes(const char *ifname, uint64_t *out_rx,
                            uint64_t *out_tx) {
  if (ifname == NULL || ifname[0] == '\0') {
    return -1;
  }
  if (out_rx != NULL) {
    *out_rx = 0;
  }
  if (out_tx != NULL) {
    *out_tx = 0;
  }
  size_t iflen = strlen(ifname);
  if (iflen >= IFNAMSIZ) {
    return -1;
  }

  int mib[6] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0};
  char *buf = NULL;
  size_t len = 0;

  for (int attempt = 0; attempt < 3; attempt++) {
    if (sysctl(mib, 6, NULL, &len, NULL, 0) != 0 || len == 0) {
      free(buf);
      return -1;
    }
    size_t alloc_len = len + (len / 4) + 4096;
    char *tmp = (char *)realloc(buf, alloc_len);
    if (tmp == NULL) {
      free(buf);
      return -1;
    }
    buf = tmp;
    len = alloc_len;
    if (sysctl(mib, 6, buf, &len, NULL, 0) == 0) {
      break;
    }
    if (errno != ENOMEM || attempt == 2) {
      free(buf);
      return -1;
    }
  }

  int32_t found = -1;
  char *next = buf;
  char *end = buf + len;
  while (next + sizeof(struct if_msghdr) <= end) {
    const struct if_msghdr *ifm = (const struct if_msghdr *)next;
    if (ifm->ifm_msglen < sizeof(struct if_msghdr) ||
        next + ifm->ifm_msglen > end) {
      break;
    }
    if (ifm->ifm_type == RTM_IFINFO2 &&
        ifm->ifm_msglen >= sizeof(struct if_msghdr2)) {
      const struct if_msghdr2 *ifm2 = (const struct if_msghdr2 *)ifm;
      const char *sdl_ptr = (const char *)(ifm2 + 1);
      const char *msg_end = next + ifm2->ifm_msglen;
      if (sdl_ptr + sizeof(struct sockaddr_dl) <= msg_end) {
        const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)sdl_ptr;
        if (sdl->sdl_family == AF_LINK && sdl->sdl_nlen == iflen &&
            sdl->sdl_data + sdl->sdl_nlen <= msg_end &&
            memcmp(sdl->sdl_data, ifname, iflen) == 0) {
          if (out_rx != NULL) {
            *out_rx = (uint64_t)ifm2->ifm_data.ifi_ibytes;
          }
          if (out_tx != NULL) {
            *out_tx = (uint64_t)ifm2->ifm_data.ifi_obytes;
          }
          found = 0;
          break;
        }
      }
    }
    next += ifm->ifm_msglen;
  }

  free(buf);
  return found;
}

int32_t dr_if_rx_bytes(const char *ifname, uint64_t *out_bytes) {
  if (out_bytes == NULL) {
    return -1;
  }
  return dr_if_traffic_bytes(ifname, out_bytes, NULL);
}

int32_t dr_if_tx_bytes(const char *ifname, uint64_t *out_bytes) {
  if (out_bytes == NULL) {
    return -1;
  }
  return dr_if_traffic_bytes(ifname, NULL, out_bytes);
}

int32_t dr_get_console_user_home(uid_t *out_uid, char *out_home,
                                 size_t out_len) {
  if (out_uid == NULL || out_home == NULL || out_len == 0) {
    return -1;
  }
  *out_uid = 0;
  out_home[0] = '\0';
  uid_t uid = 0;
  if (dr_get_console_uid(&uid) != 1 || uid == 0) {
    return 0;
  }
  struct passwd pw;
  struct passwd *result = NULL;
  char pwbuf[4096];
  if (getpwuid_r(uid, &pw, pwbuf, sizeof(pwbuf), &result) != 0 ||
      result == NULL || pw.pw_dir == NULL) {
    return -1;
  }
  if (strncmp(pw.pw_dir, "/Users/", 7) != 0 ||
      strstr(pw.pw_dir, "..") != NULL) {
    return -1;
  }
  struct stat st;
  if (lstat(pw.pw_dir, &st) != 0) {
    return -1;
  }
  if (!S_ISDIR(st.st_mode) || st.st_uid != uid || (st.st_mode & S_IWOTH) != 0) {
    return -1;
  }
  if (strlen(pw.pw_dir) + 1 > out_len) {
    return -1;
  }
  strlcpy(out_home, pw.pw_dir, out_len);
  *out_uid = uid;
  return 1;
}

static int dr_open_safe_user_dir_fd(uid_t expected_uid, const char *base_dir,
                                    const char *rel_dir) {
  if (expected_uid == 0 || base_dir == NULL || base_dir[0] != '/' ||
      strncmp(base_dir, "/Users/", 7) != 0) {
    return -1;
  }
  int dir_fd = open(base_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dir_fd < 0) {
    return -1;
  }
  struct stat st;
  if (fstat(dir_fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
      st.st_uid != expected_uid || (st.st_mode & S_IWOTH) != 0) {
    close(dir_fd);
    return -1;
  }
  if (rel_dir == NULL || rel_dir[0] == '\0') {
    return dir_fd;
  }
  const char *p = rel_dir;
  while (*p != '\0') {
    while (*p == '/') {
      p++;
    }
    if (*p == '\0') {
      break;
    }
    const char *slash = strchr(p, '/');
    size_t len = (slash != NULL) ? (size_t)(slash - p) : strlen(p);
    if (len == 0 || len >= NAME_MAX) {
      close(dir_fd);
      return -1;
    }
    if ((len == 1 && p[0] == '.') || (len == 2 && p[0] == '.' && p[1] == '.')) {
      close(dir_fd);
      return -1;
    }
    char seg[NAME_MAX + 1];
    memcpy(seg, p, len);
    seg[len] = '\0';

    int next_fd =
        openat(dir_fd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(dir_fd);
    if (next_fd < 0) {
      return -1;
    }
    if (fstat(next_fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != expected_uid || (st.st_mode & S_IWOTH) != 0) {
      close(next_fd);
      return -1;
    }
    dir_fd = next_fd;
    p = (slash != NULL) ? (slash + 1) : (p + len);
  }
  return dir_fd;
}

int32_t dr_safe_list_user_dir(uid_t expected_uid, const char *base_dir,
                              const char *rel_dir, char *out_buf,
                              size_t out_len) {
  if (out_buf == NULL || out_len == 0) {
    return -1;
  }
  out_buf[0] = '\0';
  int dir_fd = dr_open_safe_user_dir_fd(expected_uid, base_dir, rel_dir);
  if (dir_fd < 0) {
    return -1;
  }
  DIR *dp = fdopendir(dir_fd);
  if (dp == NULL) {
    close(dir_fd);
    return -1;
  }
  int32_t count = 0;
  size_t used = 0;
  struct dirent *de = NULL;
  while ((de = readdir(dp)) != NULL && count < 64) {
    const char *name = de->d_name;
    if (name[0] == '.' || name[0] == '\0') {
      continue;
    }
    if (de->d_type != DT_REG && de->d_type != DT_UNKNOWN) {
      continue;
    }
    if (!append_cstr_line(out_buf, out_len, &used, name)) {
      break;
    }
    count++;
  }
  closedir(dp);
  return count;
}

int32_t dr_safe_read_user_file(uid_t expected_uid, const char *base_dir,
                               const char *rel_path, char *out_buf,
                               size_t max_bytes, size_t *out_len) {
  if (out_buf == NULL || out_len == NULL || max_bytes == 0 ||
      rel_path == NULL || rel_path[0] == '\0' || rel_path[0] == '/') {
    return -1;
  }
  *out_len = 0;
  const char *last_slash = strrchr(rel_path, '/');
  char dir_part[PATH_MAX];
  const char *leaf = rel_path;
  if (last_slash != NULL) {
    size_t dlen = (size_t)(last_slash - rel_path);
    if (dlen >= sizeof(dir_part)) {
      return -1;
    }
    memcpy(dir_part, rel_path, dlen);
    dir_part[dlen] = '\0';
    leaf = last_slash + 1;
  } else {
    dir_part[0] = '\0';
  }
  if (leaf[0] == '\0' || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
    return -1;
  }

  int dir_fd = dr_open_safe_user_dir_fd(expected_uid, base_dir, dir_part);
  if (dir_fd < 0) {
    return -1;
  }
  int fd =
      openat(dir_fd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  close(dir_fd);
  if (fd < 0) {
    return -1;
  }
  struct stat st;
  if (fstat(fd, &st) != 0) {
    close(fd);
    return -1;
  }
  if (!S_ISREG(st.st_mode) || st.st_uid != expected_uid ||
      (st.st_mode & S_IWOTH) != 0 || st.st_nlink != 1 || st.st_size <= 0 ||
      (size_t)st.st_size > max_bytes) {
    close(fd);
    return -1;
  }

  size_t total = 0;
  while (total < max_bytes) {
    ssize_t n = read(fd, out_buf + total, max_bytes - total);
    if (n > 0) {
      total += (size_t)n;
    } else if (n == 0) {
      break;
    } else if (errno == EINTR) {
      continue;
    } else {
      close(fd);
      return -1;
    }
  }
  /* Reject if file grew past max_bytes while reading */
  if (total == max_bytes) {
    char extra;
    ssize_t n = read(fd, &extra, 1);
    if (n > 0) {
      close(fd);
      return -1;
    }
  }
  close(fd);
  *out_len = total;
  return 0;
}

int32_t dr_get_service_ipv4_ifaces(char *out_buf, size_t out_len) {
  if (out_buf == NULL || out_len == 0) {
    return -1;
  }
  out_buf[0] = '\0';
  SCDynamicStoreRef store = SCDynamicStoreCreate(
      kCFAllocatorDefault, CFSTR("co.directroute.svcifaces"), NULL, NULL);
  if (store == NULL) {
    return -1;
  }
  CFArrayRef keys = SCDynamicStoreCopyKeyList(
      store, CFSTR("State:/Network/Service/[^/]+/IPv4"));
  if (keys == NULL) {
    CFRelease(store);
    return 0;
  }
  int32_t count = 0;
  size_t used = 0;
  CFIndex n = CFArrayGetCount(keys);
  for (CFIndex i = 0; i < n; i++) {
    CFStringRef k = (CFStringRef)CFArrayGetValueAtIndex(keys, i);
    if (k == NULL || CFGetTypeID(k) != CFStringGetTypeID()) {
      continue;
    }
    CFPropertyListRef val = SCDynamicStoreCopyValue(store, k);
    if (val != NULL && CFGetTypeID(val) == CFDictionaryGetTypeID()) {
      CFStringRef ifStr = (CFStringRef)CFDictionaryGetValue(
          (CFDictionaryRef)val, kSCPropInterfaceName);
      if (ifStr != NULL && CFGetTypeID(ifStr) == CFStringGetTypeID()) {
        char buf[IFNAMSIZ + 16];
        if (CFStringGetCString(ifStr, buf, sizeof(buf),
                               kCFStringEncodingUTF8) &&
            buf[0] != '\0') {
          if (append_cstr_line(out_buf, out_len, &used, buf)) {
            count++;
          }
        }
      }
    }
    if (val != NULL) {
      CFRelease(val);
    }
  }
  CFRelease(keys);
  CFRelease(store);
  return count;
}

static bool cfdict_int_enabled(CFDictionaryRef d, CFStringRef key) {
  CFNumberRef n = (CFNumberRef)CFDictionaryGetValue(d, key);
  if (n == NULL || CFGetTypeID(n) != CFNumberGetTypeID()) {
    return false;
  }
  int v = 0;
  return CFNumberGetValue(n, kCFNumberIntType, &v) && v != 0;
}

static int cfdict_get_int(CFDictionaryRef d, CFStringRef key) {
  CFNumberRef n = (CFNumberRef)CFDictionaryGetValue(d, key);
  if (n == NULL || CFGetTypeID(n) != CFNumberGetTypeID()) {
    return 0;
  }
  int v = 0;
  if (!CFNumberGetValue(n, kCFNumberIntType, &v)) {
    return 0;
  }
  return v;
}

static void append_proxy_entry(CFDictionaryRef d, const char *kind,
                               CFStringRef enKey, CFStringRef hostKey,
                               CFStringRef portKey, char *out_buf,
                               size_t out_len, size_t *used, int32_t *count) {
  if (!cfdict_int_enabled(d, enKey)) {
    return;
  }
  int port = cfdict_get_int(d, portKey);
  if (port <= 0 || port > 65535) {
    return;
  }
  CFStringRef host = (CFStringRef)CFDictionaryGetValue(d, hostKey);
  if (host == NULL || CFGetTypeID(host) != CFStringGetTypeID()) {
    return;
  }
  char hostBuf[128];
  if (!CFStringGetCString(host, hostBuf, sizeof(hostBuf),
                          kCFStringEncodingUTF8) ||
      hostBuf[0] == '\0') {
    return;
  }
  char line[200];
  snprintf(line, sizeof(line), "%s %s %d", kind, hostBuf, port);
  if (append_cstr_line(out_buf, out_len, used, line)) {
    (*count)++;
  }
}

int32_t dr_get_global_proxies(char *out_buf, size_t out_len) {
  if (out_buf == NULL || out_len == 0) {
    return -1;
  }
  out_buf[0] = '\0';
  SCDynamicStoreRef store = SCDynamicStoreCreate(
      kCFAllocatorDefault, CFSTR("co.directroute.proxies"), NULL, NULL);
  if (store == NULL) {
    return -1;
  }
  CFPropertyListRef val =
      SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/Proxies"));
  int32_t count = 0;
  size_t used = 0;
  if (val != NULL && CFGetTypeID(val) == CFDictionaryGetTypeID()) {
    CFDictionaryRef d = (CFDictionaryRef)val;
    append_proxy_entry(d, "socks", CFSTR("SOCKSEnable"), CFSTR("SOCKSProxy"),
                       CFSTR("SOCKSPort"), out_buf, out_len, &used, &count);
    append_proxy_entry(d, "http", CFSTR("HTTPEnable"), CFSTR("HTTPProxy"),
                       CFSTR("HTTPPort"), out_buf, out_len, &used, &count);
    append_proxy_entry(d, "https", CFSTR("HTTPSEnable"), CFSTR("HTTPSProxy"),
                       CFSTR("HTTPSPort"), out_buf, out_len, &used, &count);
  }
  if (val != NULL) {
    CFRelease(val);
  }
  CFRelease(store);
  return count;
}

int32_t dr_utun_owner_pid(const char *ifname) {
  if (ifname == NULL || strncmp(ifname, "utun", 4) != 0) {
    return -1;
  }
  char *endptr = NULL;
  long unit = strtol(ifname + 4, &endptr, 10);
  if (endptr == ifname + 4 || *endptr != '\0' || unit < 0 || unit > 65534) {
    return -1;
  }
  uint32_t want_sc_unit = (uint32_t)(unit + 1);

  int bytes_needed = proc_listallpids(NULL, 0);
  if (bytes_needed <= 0) {
    return -1;
  }
  int cap_pids = bytes_needed + 128;
  pid_t *pids = (pid_t *)calloc((size_t)cap_pids, sizeof(pid_t));
  if (pids == NULL) {
    return -1;
  }
  int pid_count = proc_listallpids(pids, cap_pids * (int)sizeof(pid_t));
  if (pid_count <= 0) {
    free(pids);
    return -1;
  }
  if (pid_count > cap_pids) {
    pid_count = cap_pids;
  }

  int fd_cap = 256;
  struct proc_fdinfo *fds =
      (struct proc_fdinfo *)calloc((size_t)fd_cap, sizeof(struct proc_fdinfo));
  if (fds == NULL) {
    free(pids);
    return -1;
  }

  int32_t owner_pid = -1;
  for (int i = 0; i < pid_count && owner_pid < 0; i++) {
    pid_t pid = pids[i];
    if (pid <= 0) {
      continue;
    }
    int fd_bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (fd_bytes <= 0) {
      continue;
    }
    int n_est = fd_bytes / (int)sizeof(struct proc_fdinfo) + 16;
    if (n_est > fd_cap) {
      struct proc_fdinfo *nfds = (struct proc_fdinfo *)realloc(
          fds, (size_t)n_est * sizeof(struct proc_fdinfo));
      if (nfds == NULL) {
        continue;
      }
      fds = nfds;
      fd_cap = n_est;
    }
    int got_bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds,
                                 fd_cap * (int)sizeof(struct proc_fdinfo));
    if (got_bytes <= 0) {
      continue;
    }
    int nfds = got_bytes / (int)sizeof(struct proc_fdinfo);
    for (int j = 0; j < nfds; j++) {
      if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) {
        continue;
      }
      struct socket_fdinfo si;
      memset(&si, 0, sizeof(si));
      int sret = proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &si,
                                (int)sizeof(si));
      if (sret != (int)sizeof(si)) {
        continue;
      }
      if (si.psi.soi_kind != SOCKINFO_KERN_CTL) {
        continue;
      }
      const struct kern_ctl_info *kci = &si.psi.soi_proto.pri_kern_ctl;
      if (strcmp(kci->kcsi_name, UTUN_CONTROL_NAME) == 0 &&
          kci->kcsi_unit == want_sc_unit) {
        owner_pid = (int32_t)pid;
        break;
      }
    }
  }

  free(fds);
  free(pids);
  return owner_pid;
}

/* --- utun creation --- */

int32_t dr_open_utun(char *out_ifname, size_t out_len) {
  if (out_ifname == NULL || out_len < IFNAMSIZ) {
    errno = EINVAL;
    return -1;
  }
  int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
  if (fd < 0) {
    return -1;
  }

  struct ctl_info ci;
  memset(&ci, 0, sizeof(ci));
  strlcpy(ci.ctl_name, UTUN_CONTROL_NAME, sizeof(ci.ctl_name));
  if (ioctl(fd, CTLIOCGINFO, &ci) != 0) {
    int err = errno;
    close(fd);
    errno = err;
    return -1;
  }

  struct sockaddr_ctl sc;
  memset(&sc, 0, sizeof(sc));
  sc.sc_len = sizeof(sc);
  sc.sc_family = AF_SYSTEM;
  sc.ss_sysaddr = AF_SYS_CONTROL;
  sc.sc_id = ci.ctl_id;
  sc.sc_unit = 0; /* kernel assigns next free utunN */

  if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) != 0) {
    int err = errno;
    close(fd);
    errno = err;
    return -1;
  }

  socklen_t iflen = (socklen_t)out_len;
  memset(out_ifname, 0, out_len);
  if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, out_ifname, &iflen) !=
      0) {
    int err = errno;
    close(fd);
    errno = err;
    return -1;
  }

  int flags = fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
  return fd;
}

int32_t dr_set_iface_mtu(const char *ifname, int32_t mtu) {
  if (ifname == NULL || mtu < 576 || mtu > 9000) {
    errno = EINVAL;
    return -1;
  }
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    return -1;
  }
  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
  ifr.ifr_mtu = mtu;
  int rc = ioctl(fd, SIOCSIFMTU, &ifr);
  int err = errno;
  close(fd);
  if (rc != 0) {
    errno = err;
    return -1;
  }
  return 0;
}
