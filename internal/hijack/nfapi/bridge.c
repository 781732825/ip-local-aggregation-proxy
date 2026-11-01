#include "bridge.h"

/* cgo emits these into _cgo_export.h with matching types. */
void go_threadStart(void);
void go_threadEnd(void);
void go_tcpConnectRequest(uint64_t id, void *pConnInfo);
void go_tcpConnected(uint64_t id, void *pConnInfo);
void go_tcpClosed(uint64_t id, void *pConnInfo);
void go_tcpReceive(uint64_t id, char *buf, int32_t len);
void go_tcpSend(uint64_t id, char *buf, int32_t len);
void go_tcpCanReceive(uint64_t id);
void go_tcpCanSend(uint64_t id);
void go_udpCreated(uint64_t id, void *pConnInfo);
void go_udpClosed(uint64_t id, void *pConnInfo);
void go_udpConnectRequest(uint64_t id, void *pConnReq);
void go_udpReceive(uint64_t id, unsigned char *remoteAddress, char *buf, int32_t len, void *options);
void go_udpSend(uint64_t id, unsigned char *remoteAddress, char *buf, int32_t len, void *options);
void go_udpCanReceive(uint64_t id);
void go_udpCanSend(uint64_t id);

/*
 * Thin adapters. The driver calls these with its own signature (e.g. const
 * char*), so each one casts to what cgo exported. Handing the driver go_*
 * directly is impossible: cgo's exported types differ in const-ness and that
 * is a hard compile error in _cgo_export.c.
 */
static void f_threadStart(void) { go_threadStart(); }
static void f_threadEnd(void) { go_threadEnd(); }

static void f_tcpConnectRequest(ENDPOINT_ID id, NF_TCP_CONN_INFO *p) {
	go_tcpConnectRequest(id, (void *)p);
}
static void f_tcpConnected(ENDPOINT_ID id, NF_TCP_CONN_INFO *p) {
	go_tcpConnected(id, (void *)p);
}
static void f_tcpClosed(ENDPOINT_ID id, NF_TCP_CONN_INFO *p) {
	go_tcpClosed(id, (void *)p);
}
static void f_tcpReceive(ENDPOINT_ID id, char *buf, int len) {
	go_tcpReceive(id, buf, (int32_t)len);
}
static void f_tcpSend(ENDPOINT_ID id, char *buf, int len) {
	go_tcpSend(id, buf, (int32_t)len);
}
static void f_tcpCanReceive(ENDPOINT_ID id) { go_tcpCanReceive(id); }
static void f_tcpCanSend(ENDPOINT_ID id) { go_tcpCanSend(id); }

static void f_udpCreated(ENDPOINT_ID id, void *p) { go_udpCreated(id, p); }
static void f_udpConnectRequest(ENDPOINT_ID id, void *p) { go_udpConnectRequest(id, p); }
static void f_udpClosed(ENDPOINT_ID id, void *p) { go_udpClosed(id, p); }
static void f_udpReceive(ENDPOINT_ID id, unsigned char *ra, char *buf, int len, void *opt) {
	go_udpReceive(id, ra, buf, (int32_t)len, opt);
}
static void f_udpSend(ENDPOINT_ID id, unsigned char *ra, char *buf, int len, void *opt) {
	go_udpSend(id, ra, buf, (int32_t)len, opt);
}
static void f_udpCanReceive(ENDPOINT_ID id) { go_udpCanReceive(id); }
static void f_udpCanSend(ENDPOINT_ID id) { go_udpCanSend(id); }

static NF_EventHandler g_eh;

int nf_bridge_init(uintptr_t fnInit, char *driverName) {
	g_eh.threadStart = f_threadStart;
	g_eh.threadEnd = f_threadEnd;
	g_eh.tcpConnectRequest = f_tcpConnectRequest;
	g_eh.tcpConnected = f_tcpConnected;
	g_eh.tcpClosed = f_tcpClosed;
	g_eh.tcpReceive = f_tcpReceive;
	g_eh.tcpSend = f_tcpSend;
	g_eh.tcpCanReceive = f_tcpCanReceive;
	g_eh.tcpCanSend = f_tcpCanSend;
	g_eh.udpCreated = f_udpCreated;
	g_eh.udpConnectRequest = f_udpConnectRequest;
	g_eh.udpClosed = f_udpClosed;
	g_eh.udpReceive = f_udpReceive;
	g_eh.udpSend = f_udpSend;
	g_eh.udpCanReceive = f_udpCanReceive;
	g_eh.udpCanSend = f_udpCanSend;
	return ((int (*)(const char *, NF_EventHandler *))fnInit)(driverName, &g_eh);
}

int nf_bridge_add_rule(uintptr_t fnAddRule, int proto, int dir, int family, unsigned long flag) {
	NF_RULE r;
	memset(&r, 0, sizeof(r));
	r.protocol = proto;
	r.direction = (unsigned char)dir;
	r.ip_family = (unsigned short)family;
	r.filteringFlag = flag;
	return ((int (*)(NF_RULE *, int))fnAddRule)(&r, 0);
}

int nf_bridge_rule_size(void) { return (int)sizeof(NF_RULE); }
int nf_bridge_conn_info_size(void) { return (int)sizeof(NF_TCP_CONN_INFO); }

static uint64_t g_last_id;

uint64_t nf_ci_id(void) { return g_last_id; }
uint32_t nf_ci_pid(void *p) { return ((NF_TCP_CONN_INFO *)p)->processId; }
uint16_t nf_ci_family(void *p) { return ((NF_TCP_CONN_INFO *)p)->ip_family; }
void nf_ci_local(void *p, unsigned char *out28) {
	memcpy(out28, ((NF_TCP_CONN_INFO *)p)->localAddress, 28);
}
void nf_ci_remote(void *p, unsigned char *out28) {
	memcpy(out28, ((NF_TCP_CONN_INFO *)p)->remoteAddress, 28);
}

void nf_write_redirect(void *p, unsigned short port) {
	unsigned char *b = ((NF_TCP_CONN_INFO *)p)->remoteAddress;
	unsigned short family = (unsigned short)(b[0] | (b[1] << 8));
	b[2] = (unsigned char)(port >> 8);
	b[3] = (unsigned char)(port & 0xFF);
	if (family == AF_INET) {
		b[4] = 127; b[5] = 0; b[6] = 0; b[7] = 1;
	} else if (family == AF_INET6) {
		memset(b + 8, 0, 10);
		b[18] = 0xFF; b[19] = 0xFF;
		b[20] = 127; b[21] = 0; b[22] = 0; b[23] = 1;
	}
}

uint16_t nf_sock_port(const unsigned char *sa28) {
	return (uint16_t)((sa28[2] << 8) | sa28[3]);
}

void nf_set_last_id(uint64_t id) { g_last_id = id; }
