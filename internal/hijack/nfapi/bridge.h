#ifndef IPPROXY_NF_BRIDGE_H
#define IPPROXY_NF_BRIDGE_H

/*
 * C bridge for netfilter2.sys.
 *
 * The struct declarations must stay in C: netfilter2.h wraps every structure in
 * #pragma pack(push, 1), and a hand-mirrored Go struct silently misaligns
 * ip_family / filteringFlag. When that happens nf_addRule still returns success
 * but matches nothing, which is a very expensive bug to chase.
 *
 * The go_* prototypes are intentionally NOT declared here. cgo emits them into
 * _cgo_export.h with its own types; declaring them again causes
 * "conflicting types for 'go_tcpReceive'".
 */

/* winsock2.h must precede windows.h or the compiler warns and the AF_*
 * constants come from the wrong header. */
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <string.h>

#pragma pack(push, 1)

#define NF_MAX_ADDRESS_LENGTH    28
#define NF_MAX_IP_ADDRESS_LENGTH 16

typedef struct _NF_RULE {
	int            protocol;
	unsigned long  processId;
	unsigned char  direction;
	unsigned short localPort;
	unsigned short remotePort;
	unsigned short ip_family;
	unsigned char  localIpAddress[NF_MAX_IP_ADDRESS_LENGTH];
	unsigned char  localIpAddressMask[NF_MAX_IP_ADDRESS_LENGTH];
	unsigned char  remoteIpAddress[NF_MAX_IP_ADDRESS_LENGTH];
	unsigned char  remoteIpAddressMask[NF_MAX_IP_ADDRESS_LENGTH];
	unsigned long  filteringFlag;
} NF_RULE;

typedef struct _NF_TCP_CONN_INFO {
	unsigned long  filteringFlag;
	unsigned long  processId;
	unsigned char  direction;
	unsigned short ip_family;
	unsigned char  localAddress[NF_MAX_ADDRESS_LENGTH];
	unsigned char  remoteAddress[NF_MAX_ADDRESS_LENGTH];
} NF_TCP_CONN_INFO;

typedef uint64_t ENDPOINT_ID;

typedef void (*fn_void)(void);
typedef void (*fn_tcp_conn)(ENDPOINT_ID id, NF_TCP_CONN_INFO *pConnInfo);
typedef void (*fn_tcp_buf)(ENDPOINT_ID id, char *buf, int len);
typedef void (*fn_tcp_id)(ENDPOINT_ID id);
typedef void (*fn_udp_conn)(ENDPOINT_ID id, void *pConnInfo);
typedef void (*fn_udp_conn_req)(ENDPOINT_ID id, void *pConnReq);
typedef void (*fn_udp_buf)(ENDPOINT_ID id, unsigned char *remoteAddress, char *buf, int len, void *options);

typedef struct _NF_EventHandler {
	fn_void          threadStart;
	fn_void          threadEnd;
	fn_tcp_conn      tcpConnectRequest;
	fn_tcp_conn      tcpConnected;
	fn_tcp_conn      tcpClosed;
	fn_tcp_buf       tcpReceive;
	fn_tcp_buf       tcpSend;
	fn_tcp_id        tcpCanReceive;
	fn_tcp_id        tcpCanSend;
	fn_udp_conn      udpCreated;
	fn_udp_conn_req  udpConnectRequest;
	fn_udp_conn      udpClosed;
	fn_udp_buf       udpReceive;
	fn_udp_buf       udpSend;
	fn_tcp_id        udpCanReceive;
	fn_tcp_id        udpCanSend;
} NF_EventHandler;

#pragma pack(pop)

int nf_bridge_init(uintptr_t fnInit, char *driverName);

/* Accessors: cgo does not always surface packed-struct fields, and reading them
 * through helpers keeps every layout assumption in one place. */
uint64_t nf_ci_id(void);
uint32_t nf_ci_pid(void *pConnInfo);
uint16_t nf_ci_family(void *pConnInfo);
void     nf_ci_local(void *pConnInfo, unsigned char *out28);
void     nf_ci_remote(void *pConnInfo, unsigned char *out28);
/* nf_write_redirect points remoteAddress at 127.0.0.1:port (v4 or v4-mapped). */
void     nf_write_redirect(void *pConnInfo, unsigned short port);
/* nf_sock_port returns the port from a 28-byte sockaddr buffer. */
uint16_t nf_sock_port(const unsigned char *sa28);
void     nf_set_last_id(uint64_t id);
int nf_bridge_add_rule(uintptr_t fnAddRule, int proto, int dir, int family, unsigned long flag);
int nf_bridge_rule_size(void);
int nf_bridge_conn_info_size(void);

#endif
