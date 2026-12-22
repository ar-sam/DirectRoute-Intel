#ifndef DIRECT_EGRESS_PROTO_H
#define DIRECT_EGRESS_PROTO_H

#include <stdint.h>

#define DR_EGRESS_MAGIC_REQ 0x44524547u  /* "DREG" */
#define DR_EGRESS_MAGIC_RESP 0x44524552u /* "DRER" */
#define DR_EGRESS_PROTO_VER 1u

enum {
  DR_EGRESS_OP_PING = 0,
  DR_EGRESS_OP_TCP = 1,
  DR_EGRESS_OP_UDP = 2,
  DR_EGRESS_OP_ICMP = 3,
  DR_EGRESS_OP_CANCEL = 4
};

/* Capability flags returned in dr_egress_resp.reserved for DR_EGRESS_OP_PING */
#define DR_EGRESS_CAP_CANCEL (1u << 0)

typedef struct __attribute__((packed)) dr_egress_req {
  uint32_t magic;
  uint16_t version;
  uint16_t op;
  uint64_t req_id;
  uint8_t family;    /* AF_INET or AF_INET6 */
  uint8_t connected; /* 1 = connect(), 0 = bind ephemeral */
  uint16_t port;     /* host byte order */
  uint32_t if_index; /* physical interface index */
  uint32_t timeout_ms;
  uint32_t scope_id;
  uint8_t addr[16]; /* IPv4 in addr[0..3], IPv6 in addr[0..15] */
} dr_egress_req_t;

typedef struct __attribute__((packed)) dr_egress_resp {
  uint32_t magic;
  uint16_t version;
  uint16_t local_port; /* host byte order */
  uint64_t req_id;
  int32_t err_no; /* 0 on success, positive errno on failure */
  uint32_t reserved;
} dr_egress_resp_t;

#endif /* DIRECT_EGRESS_PROTO_H */
