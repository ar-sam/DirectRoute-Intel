#define _DARWIN_C_SOURCE

#include "egress_proto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_INFLIGHT 256
#define DEFAULT_TIMEOUT_MS 5000u
#define MIN_TIMEOUT_MS 100u
#define MAX_TIMEOUT_MS 30000u

typedef struct inflight_conn {
  bool active;
  int fd;
  uint64_t req_id;
  uint8_t family;
  uint64_t deadline_ms;
} inflight_conn_t;

static uint64_t now_monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000u);
}

static uint32_t clamp_timeout_ms(uint32_t t) {
  if (t == 0) {
    return DEFAULT_TIMEOUT_MS;
  }
  if (t < MIN_TIMEOUT_MS) {
    return MIN_TIMEOUT_MS;
  }
  if (t > MAX_TIMEOUT_MS) {
    return MAX_TIMEOUT_MS;
  }
  return t;
}

static int set_nonblocking(int fd, bool nb) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0) {
    return -1;
  }
  if (nb) {
    flags |= O_NONBLOCK;
  } else {
    flags &= ~O_NONBLOCK;
  }
  return fcntl(fd, F_SETFL, flags);
}

static int set_bound_interface(int fd, uint8_t family, uint32_t if_index) {
  if (if_index == 0) {
    errno = EINVAL;
    return -1;
  }
  unsigned int idx = (unsigned int)if_index;
  if (family == AF_INET) {
    return setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx));
  }
  if (family == AF_INET6) {
    return setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, sizeof(idx));
  }
  errno = EAFNOSUPPORT;
  return -1;
}

static uint16_t read_local_port(int fd, uint8_t family) {
  struct sockaddr_storage ss;
  socklen_t slen = sizeof(ss);
  memset(&ss, 0, sizeof(ss));
  if (getsockname(fd, (struct sockaddr *)&ss, &slen) != 0) {
    return 0;
  }
  if (family == AF_INET && slen >= sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)&ss;
    return ntohs(sin->sin_port);
  }
  if (family == AF_INET6 && slen >= sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&ss;
    return ntohs(sin6->sin6_port);
  }
  return 0;
}

static void build_sockaddr(const dr_egress_req_t *req, struct sockaddr_storage *ss,
                           socklen_t *slen) {
  memset(ss, 0, sizeof(*ss));
  if (req->family == AF_INET) {
    struct sockaddr_in *sin = (struct sockaddr_in *)ss;
    sin->sin_len = sizeof(*sin);
    sin->sin_family = AF_INET;
    sin->sin_port = htons(req->port);
    memcpy(&sin->sin_addr, req->addr, 4);
    *slen = sizeof(*sin);
  } else {
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
    sin6->sin6_len = sizeof(*sin6);
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = htons(req->port);
    sin6->sin6_scope_id = req->scope_id;
    memcpy(&sin6->sin6_addr, req->addr, 16);
    *slen = sizeof(*sin6);
  }
}

static int send_response(int sock_fd, uint64_t req_id, int32_t err_no,
                         uint16_t local_port, int pass_fd, uint32_t caps) {
  dr_egress_resp_t resp;
  memset(&resp, 0, sizeof(resp));
  resp.magic = DR_EGRESS_MAGIC_RESP;
  resp.version = DR_EGRESS_PROTO_VER;
  resp.local_port = local_port;
  resp.req_id = req_id;
  resp.err_no = err_no;
  resp.reserved = caps;

  struct iovec iov;
  iov.iov_base = &resp;
  iov.iov_len = sizeof(resp);

  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;

  union {
    struct cmsghdr cm;
    char buf[CMSG_SPACE(sizeof(int))];
  } ctrl;

  if (pass_fd >= 0 && err_no == 0) {
    memset(&ctrl, 0, sizeof(ctrl));
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(int));
  }

  for (;;) {
    ssize_t n = sendmsg(sock_fd, &msg, 0);
    if (n >= 0) {
      return 0;
    }
    if (errno == EINTR) {
      continue;
    }
    return -1;
  }
}

static void finish_inflight(int sock_fd, inflight_conn_t *slot, int32_t err_no) {
  uint16_t lport = 0;
  int pass_fd = -1;
  if (err_no == 0) {
    (void)set_nonblocking(slot->fd, false);
    lport = read_local_port(slot->fd, slot->family);
    pass_fd = slot->fd;
  }
  (void)send_response(sock_fd, slot->req_id, err_no, lport, pass_fd, 0);
  close(slot->fd);
  slot->active = false;
  slot->fd = -1;
  slot->req_id = 0;
}

static void handle_cancel(const dr_egress_req_t *req,
                          inflight_conn_t inflight[MAX_INFLIGHT]) {
  if (req->req_id == 0) {
    return;
  }
  for (int i = 0; i < MAX_INFLIGHT; i++) {
    if (inflight[i].active && inflight[i].req_id == req->req_id) {
      if (inflight[i].fd >= 0) {
        close(inflight[i].fd);
      }
      inflight[i].active = false;
      inflight[i].fd = -1;
      inflight[i].req_id = 0;
      return;
    }
  }
}

static void handle_request(int sock_fd, const dr_egress_req_t *req,
                           inflight_conn_t inflight[MAX_INFLIGHT]) {
  if (req->magic != DR_EGRESS_MAGIC_REQ || req->version != DR_EGRESS_PROTO_VER) {
    (void)send_response(sock_fd, req->req_id, EPROTO, 0, -1, 0);
    return;
  }

  if (req->op == DR_EGRESS_OP_PING) {
    (void)send_response(sock_fd, req->req_id, 0, 0, -1, DR_EGRESS_CAP_CANCEL);
    return;
  }

  if (req->op == DR_EGRESS_OP_CANCEL) {
    /* Advisory cancel: no-op if already finished, no response packet sent. */
    handle_cancel(req, inflight);
    return;
  }

  if (req->family != AF_INET && req->family != AF_INET6) {
    (void)send_response(sock_fd, req->req_id, EAFNOSUPPORT, 0, -1, 0);
    return;
  }

  int sock_type = 0;
  int proto = 0;
  switch (req->op) {
  case DR_EGRESS_OP_TCP:
    sock_type = SOCK_STREAM;
    proto = IPPROTO_TCP;
    break;
  case DR_EGRESS_OP_UDP:
    sock_type = SOCK_DGRAM;
    proto = IPPROTO_UDP;
    break;
  case DR_EGRESS_OP_ICMP:
    sock_type = SOCK_DGRAM;
    proto = (req->family == AF_INET) ? IPPROTO_ICMP : IPPROTO_ICMPV6;
    break;
  default:
    (void)send_response(sock_fd, req->req_id, EINVAL, 0, -1, 0);
    return;
  }

  int fd = socket((int)req->family, sock_type, proto);
  if (fd < 0) {
    (void)send_response(sock_fd, req->req_id, errno, 0, -1, 0);
    return;
  }

  int no_sigpipe = 1;
  (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));

  if (set_bound_interface(fd, req->family, req->if_index) != 0) {
    int err = errno;
    close(fd);
    (void)send_response(sock_fd, req->req_id, err, 0, -1, 0);
    return;
  }

  if (req->op == DR_EGRESS_OP_TCP) {
    int free_idx = -1;
    for (int i = 0; i < MAX_INFLIGHT; i++) {
      if (!inflight[i].active) {
        free_idx = i;
        break;
      }
    }
    if (free_idx < 0) {
      close(fd);
      (void)send_response(sock_fd, req->req_id, EBUSY, 0, -1, 0);
      return;
    }

    if (set_nonblocking(fd, true) != 0) {
      int err = errno;
      close(fd);
      (void)send_response(sock_fd, req->req_id, err, 0, -1, 0);
      return;
    }

    struct sockaddr_storage ss;
    socklen_t slen = 0;
    build_sockaddr(req, &ss, &slen);

    int rc = connect(fd, (const struct sockaddr *)&ss, slen);
    if (rc == 0) {
      (void)set_nonblocking(fd, false);
      uint16_t lport = read_local_port(fd, req->family);
      (void)send_response(sock_fd, req->req_id, 0, lport, fd, 0);
      close(fd);
      return;
    }
    if (errno != EINPROGRESS) {
      int err = errno;
      close(fd);
      (void)send_response(sock_fd, req->req_id, err, 0, -1, 0);
      return;
    }

    inflight[free_idx].active = true;
    inflight[free_idx].fd = fd;
    inflight[free_idx].req_id = req->req_id;
    inflight[free_idx].family = req->family;
    inflight[free_idx].deadline_ms =
        now_monotonic_ms() + (uint64_t)clamp_timeout_ms(req->timeout_ms);
    return;
  }

  /* UDP or ICMP datagram socket */
  if (req->connected != 0) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    build_sockaddr(req, &ss, &slen);
    if (connect(fd, (const struct sockaddr *)&ss, slen) != 0) {
      int err = errno;
      close(fd);
      (void)send_response(sock_fd, req->req_id, err, 0, -1, 0);
      return;
    }
  } else {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    memset(&ss, 0, sizeof(ss));
    if (req->family == AF_INET) {
      struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
      sin->sin_len = sizeof(*sin);
      sin->sin_family = AF_INET;
      sin->sin_port = htons(0);
      sin->sin_addr.s_addr = htonl(INADDR_ANY);
      slen = sizeof(*sin);
    } else {
      struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
      sin6->sin6_len = sizeof(*sin6);
      sin6->sin6_family = AF_INET6;
      sin6->sin6_port = htons(0);
      sin6->sin6_addr = in6addr_any;
      slen = sizeof(*sin6);
    }
    if (bind(fd, (const struct sockaddr *)&ss, slen) != 0) {
      int err = errno;
      close(fd);
      (void)send_response(sock_fd, req->req_id, err, 0, -1, 0);
      return;
    }
  }

  uint16_t lport = read_local_port(fd, req->family);
  (void)send_response(sock_fd, req->req_id, 0, lport, fd, 0);
  close(fd);
}

static int parse_fd_arg(int argc, char **argv) {
  int sock_fd = 3; /* Default ExtraFiles[0] in Go */
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--fd") == 0 && i + 1 < argc) {
      char *end = NULL;
      long val = strtol(argv[i + 1], &end, 10);
      if (end == argv[i + 1] || *end != '\0' || val < 0 || val > 1024) {
        return -1;
      }
      sock_fd = (int)val;
      i++;
    } else {
      return -1;
    }
  }
  return sock_fd;
}

int main(int argc, char **argv) {
  (void)signal(SIGPIPE, SIG_IGN);

  int sock_fd = parse_fd_arg(argc, argv);
  if (sock_fd < 0) {
    return 2;
  }

  /* Verify sock_fd is a valid socket descriptor */
  int stype = 0;
  socklen_t slen = sizeof(stype);
  if (getsockopt(sock_fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0 ||
      stype != SOCK_DGRAM) {
    return 3;
  }

  inflight_conn_t inflight[MAX_INFLIGHT];
  memset(inflight, 0, sizeof(inflight));
  for (int i = 0; i < MAX_INFLIGHT; i++) {
    inflight[i].fd = -1;
  }

  for (;;) {
    struct pollfd pfds[1 + MAX_INFLIGHT];
    int slot_map[1 + MAX_INFLIGHT];
    nfds_t nfds = 0;

    pfds[nfds].fd = sock_fd;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    slot_map[nfds] = -1;
    nfds++;

    uint64_t now = now_monotonic_ms();
    int poll_timeout = -1;

    for (int i = 0; i < MAX_INFLIGHT; i++) {
      if (!inflight[i].active) {
        continue;
      }
      if (now >= inflight[i].deadline_ms) {
        finish_inflight(sock_fd, &inflight[i], ETIMEDOUT);
        continue;
      }
      uint64_t rem = inflight[i].deadline_ms - now;
      if (poll_timeout < 0 || rem < (uint64_t)poll_timeout) {
        poll_timeout = (rem > 60000u) ? 60000 : (int)rem;
      }
      pfds[nfds].fd = inflight[i].fd;
      pfds[nfds].events = POLLOUT;
      pfds[nfds].revents = 0;
      slot_map[nfds] = i;
      nfds++;
    }

    int prc = poll(pfds, nfds, poll_timeout);
    if (prc < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }

    /* Check completed connects */
    for (nfds_t idx = 1; idx < nfds; idx++) {
      int slot_idx = slot_map[idx];
      if (slot_idx < 0 || !inflight[slot_idx].active) {
        continue;
      }
      if (pfds[idx].revents != 0) {
        int so_err = 0;
        socklen_t err_len = sizeof(so_err);
        if (getsockopt(inflight[slot_idx].fd, SOL_SOCKET, SO_ERROR, &so_err,
                       &err_len) != 0) {
          so_err = errno;
        }
        finish_inflight(sock_fd, &inflight[slot_idx], (int32_t)so_err);
      }
    }

    /* Check incoming request from directrouted */
    if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
      if (!(pfds[0].revents & POLLIN)) {
        break;
      }
    }
    if (pfds[0].revents & POLLIN) {
      bool peer_closed = false;
      for (int batch = 0; batch < 32; batch++) {
        dr_egress_req_t req;
        ssize_t n = recv(sock_fd, &req, sizeof(req), MSG_DONTWAIT);
        if (n == 0) {
          /* Peer closed socketpair */
          peer_closed = true;
          break;
        }
        if (n < 0) {
          if (errno == EINTR) {
            continue;
          }
          if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
          }
          peer_closed = true;
          break;
        }
        if ((size_t)n != sizeof(req)) {
          continue;
        }
        handle_request(sock_fd, &req, inflight);
      }
      if (peer_closed) {
        break;
      }
    }
  }

  for (int i = 0; i < MAX_INFLIGHT; i++) {
    if (inflight[i].active && inflight[i].fd >= 0) {
      close(inflight[i].fd);
    }
  }
  close(sock_fd);
  return 0;
}
