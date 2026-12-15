#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../src/coreapi.c"
#include <arpa/inet.h>
#include <sys/socket.h>

static int fd_reachable;

static void on_fd_event(struct c2 *c2, int event, void *arg)
{
	if (event & C2_REACHABLE)
		fd_reachable++;
}

#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); exit(1); \
} } while (0)

int main(void)
{
	log_set_level(-1);
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(listener >= 0);
	struct sockaddr_in addr = {.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	CHECK(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	CHECK(listen(listener, 1) == 0);
	socklen_t addr_len = sizeof(addr);
	CHECK(getsockname(listener, (struct sockaddr *)&addr, &addr_len) == 0);
	struct mettle *m = mettle();
	CHECK(m != NULL);
	struct c2 *c2 = mettle_get_c2(m);
	struct tlv_dispatcher *td = tlv_dispatcher_new(NULL, NULL);
	CHECK(td != NULL);
	struct tlv_handler_ctx ctx = {.arg = m, .td = td, .id = "transport-test",
		.command_id = COMMAND_ID_CORE_TRANSPORT_LIST};
	ctx.req = tlv_packet_new(TLV_PACKET_TYPE_REQUEST, 0);
	CHECK(ctx.req != NULL);

	/* An empty transport set is a valid empty response. */
	struct tlv_packet *response = core_transport_list(&ctx);
	CHECK(response != NULL);
	size_t len;
	CHECK(tlv_packet_get_raw(response, TLV_TYPE_C2, &len) == NULL);
	tlv_packet_free(response);

	CHECK(c2_add_transport_uri(c2, "fd://invalid") < 0);
	CHECK(c2_add_transport_uri(c2, "fd://2147483648") < 0);
	int pipe_fds[2];
	CHECK(pipe(pipe_fds) == 0);
	char fd_uri[64];
	snprintf(fd_uri, sizeof(fd_uri), "fd://%d", pipe_fds[0]);
	CHECK(c2_add_transport_uri(c2, fd_uri) < 0);
	CHECK(fcntl(pipe_fds[0], F_GETFD) >= 0);
	close(pipe_fds[0]);
	close(pipe_fds[1]);

	/* An inherited TCP socket must be usable before reporting readiness. */
	int inherited = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(inherited >= 0);
	CHECK(connect(inherited, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	int peer = accept(listener, NULL, NULL);
	CHECK(peer >= 0);
	struct c2 *fd_c2 = c2_new(mettle_get_loop(m));
	CHECK(fd_c2 != NULL);
	snprintf(fd_uri, sizeof(fd_uri), "fd://%d", inherited);
	CHECK(c2_add_transport_uri(fd_c2, fd_uri) == 0);
	c2_set_cbs(fd_c2, NULL, NULL, on_fd_event, NULL);
	CHECK(c2_start(fd_c2) == 0);
	ev_run(mettle_get_loop(m), EVRUN_NOWAIT);
	CHECK(fd_reachable == 1);
	CHECK(c2_transport_get_socket_fd(c2_get_current_transport(fd_c2)) == inherited);
	CHECK(c2_write(fd_c2, "ok", 2) == 2);
	char ack[2];
	CHECK(read(peer, ack, sizeof(ack)) == sizeof(ack) && !memcmp(ack, "ok", 2));
	c2_free(fd_c2);
	close(peer);

	char uri[256], expected_uri[128];
	snprintf(expected_uri, sizeof(expected_uri), "http://127.0.0.1:%u/first/",
		ntohs(addr.sin_port));
	snprintf(uri, sizeof(uri), "%s|--ua legacy-agent", expected_uri);
	struct c2_transport_config *tc = calloc(1, sizeof(*tc));
	CHECK(tc != NULL);
	tc->comm_timeout = 17;
	tc->retry_total = 23;
	tc->retry_wait = 29;
	tc->user_agent = strdup("configured-agent");
	tc->proxy_url = strdup(expected_uri);
	tc->c2_uuid = strdup("transport-uuid");
	tc->c2_get = calloc(1, sizeof(*tc->c2_get));
	CHECK(tc->c2_get != NULL);
	tc->c2_get->enc_uuid = C2_ENCODING_B64URL;
	tc->c2_get->uuid_header = strdup("X-Test-UUID");
	CHECK(c2_add_transport_uri_config(c2, uri, tc) == 0);
	snprintf(uri, sizeof(uri), "http://127.0.0.1:%u/second/", ntohs(addr.sin_port));
	CHECK(c2_add_transport_uri(c2, uri) == 0);
	CHECK(c2_start(c2) == 0);
	ev_run(mettle_get_loop(m), EVRUN_NOWAIT);

	response = core_transport_list(&ctx);
	CHECK(response != NULL);
	uint32_t number;
	CHECK(tlv_packet_get_u32(response, TLV_TYPE_SESSION_EXPIRY, &number) == 0);
	struct tlv_iterator it = {.packet = response, .value_type = TLV_TYPE_C2};
	void *raw = tlv_packet_iterate(&it, &len);
	CHECK(raw != NULL);
	struct tlv_packet *group = tlv_packet_from_raw(TLV_TYPE_C2, raw, len);
	CHECK(group != NULL);
	CHECK(!strcmp(tlv_packet_get_str(group, TLV_TYPE_C2_URL), expected_uri));
	CHECK(!strcmp(tlv_packet_get_str(group, TLV_TYPE_C2_UA), "legacy-agent"));
	CHECK(tlv_packet_get_u32(group, TLV_TYPE_C2_COMM_TIMEOUT, &number) == 0 && number == 17);
	CHECK(tlv_packet_get_u32(group, TLV_TYPE_C2_RETRY_TOTAL, &number) == 0 && number == 23);
	CHECK(tlv_packet_get_u32(group, TLV_TYPE_C2_RETRY_WAIT, &number) == 0 && number == 29);
	CHECK(!strcmp(tlv_packet_get_str(group, TLV_TYPE_C2_UUID), "transport-uuid"));
	raw = tlv_packet_get_raw(group, TLV_TYPE_C2_GET, &len);
	CHECK(raw != NULL);
	struct tlv_packet *verb = tlv_packet_from_raw(TLV_TYPE_C2_GET, raw, len);
	CHECK(verb != NULL);
	CHECK(tlv_packet_get_u32(verb, TLV_TYPE_C2_ENC_UUID, &number) == 0 && number == C2_ENCODING_B64URL);
	CHECK(!strcmp(tlv_packet_get_str(verb, TLV_TYPE_C2_UUID_HEADER), "X-Test-UUID"));
	tlv_packet_free(verb);
	tlv_packet_free(group);
	raw = tlv_packet_iterate(&it, &len);
	CHECK(raw != NULL);
	group = tlv_packet_from_raw(TLV_TYPE_C2, raw, len);
	CHECK(group != NULL);
	CHECK(!strcmp(tlv_packet_get_str(group, TLV_TYPE_C2_URL), uri));
	CHECK(tlv_packet_iterate(&it, &len) == NULL);
	tlv_packet_free(group);
	tlv_packet_free(response);
	tlv_packet_free(ctx.req);
	tlv_dispatcher_free(td);
	mettle_free(m);
	close(listener);
	puts("transport list checks passed");
	return 0;
}
