#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <eio.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "c2.h"
#include "log.h"

#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #expr, strerror(errno)); \
	exit(1); } } while (0)

static struct ev_loop *loop;
static struct c2 *test_c2;
static struct c2 *cancelled_c2;
static volatile int *posts;
static int queued, queued_second, drained, cancelled;
static pid_t server_pid;

static void cleanup(void)
{
	if (server_pid > 0) {
		kill(server_pid, SIGKILL);
		waitpid(server_pid, NULL, 0);
	}
}

static void serve(int listener)
{
	for (;;) {
		int sock = accept(listener, NULL, NULL);
		if (sock < 0)
			_exit(2);
		char request[8192];
		size_t len = 0;
		char *end = NULL;
		while (!end && len + 1 < sizeof(request)) {
			ssize_t n = read(sock, request + len, sizeof(request) - len - 1);
			if (n <= 0)
				_exit(3);
			len += n;
			request[len] = '\0';
			end = strstr(request, "\r\n\r\n");
		}
		if (!end)
			_exit(4);
		int post = !strncmp(request, "POST ", 5);
		if (post) {
			const char *body = posts[0] < 3 ? "ack" : "next";
			size_t body_len = strlen(body);
			char *content_length = strcasestr(request, "\r\nContent-Length:");
			if (!content_length || strtol(content_length + 17, NULL, 10) != body_len)
				_exit(5);
			size_t offset = end + 4 - request;
			while (len < offset + body_len) {
				ssize_t n = read(sock, request + len, sizeof(request) - len);
				if (n <= 0)
					_exit(6);
				len += n;
			}
			if (memcmp(request + offset, body, body_len))
				_exit(7);
			posts[0]++;
			/* Keep the POST in flight long enough to expose premature drain. */
			usleep(250000);
			if (posts[0] == 2) {
				/* A failed connection must carry queued replies to the backup. */
				close(sock);
				continue;
			}
			if (posts[0] == 3)
				posts[4] = !strncmp(request, "POST /backup ", 13);
		} else if (++posts[2] == 2) {
			/* A repeating timer must not submit GETs while this one runs. */
			struct pollfd pfd = {.fd = listener, .events = POLLIN};
			posts[3] = poll(&pfd, 1, 300) > 0;
		}
		const char *response = post && posts[0] == 1 ?
			"HTTP/1.1 503 Retry\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" :
			"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
		if (post && posts[0] == 4)
			posts[1] = 1;
		if (write(sock, response, strlen(response)) != (ssize_t)strlen(response))
			_exit(8);
		close(sock);
		if (post && posts[0] == 4)
			_exit(0);
	}
}

static void on_drained(struct c2 *c2, void *arg)
{
	CHECK(posts[0] == 4 && posts[1]);
	CHECK(!posts[3]);
	CHECK(posts[4]);
	CHECK(!c2_transport_egress_pending(c2));
	drained++;
	ev_break(loop, EVBREAK_ALL);
}

static void serve_cancellation(int listener)
{
	int sock = accept(listener, NULL, NULL);
	if (sock < 0)
		_exit(2);
	char buf[4096];
	if (read(sock, buf, sizeof(buf)) <= 0)
		_exit(3);
	posts[5] = 1;
	usleep(200000);
	const char response[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
	if (write(sock, response, sizeof(response) - 1) != sizeof(response) - 1)
		_exit(4);
	close(sock);
	_exit(0);
}

static void on_event(struct c2 *c2, int event, void *arg)
{
	if ((event & C2_REACHABLE) && posts[2] >= 2 && !queued) {
		queued = 1;
		CHECK(c2_write(c2, "ack", 3) == 3);
		CHECK(c2_transport_egress_pending(c2));
		c2_when_egress_drained(c2, on_drained, NULL);
		CHECK(!drained);
	}
}

static void poll_eio(struct ev_loop *ev, ev_timer *w, int revents)
{
	eio_poll();
	if (posts[0] == 1 && !queued_second) {
		queued_second = 1;
		CHECK(c2_write(test_c2, "next", 4) == 4);
	}
	if (cancelled_c2 && posts[5]) {
		c2_free(cancelled_c2);
		cancelled_c2 = NULL;
		cancelled = 1;
	}
	if (cancelled && !eio_nreqs())
		ev_break(loop, EVBREAK_ALL);
}

static void eio_notify(void)
{
	/* The test drives completions with poll_eio's timer. */
}

int main(void)
{
	/* Partly sent TCP messages must survive movement into an HTTP queue. */
	struct buffer_queue *src = buffer_queue_new(), *dst = buffer_queue_new();
	CHECK(src && dst);
	CHECK(buffer_queue_add(src, "abcdef", 6) == 0);
	CHECK(buffer_queue_drain(src, 2) == 2);
	size_t remaining;
	void *body = buffer_queue_peek_msg(src, &remaining);
	CHECK(remaining == 4 && !memcmp(body, "cdef", remaining));
	CHECK(buffer_queue_move_all(dst, src) == 4);
	CHECK(buffer_queue_len(src) == 0 && buffer_queue_len(dst) == 4);
	body = buffer_queue_remove_msg(dst, &remaining);
	CHECK(remaining == 4 && !memcmp(body, "cdef", remaining));
	free(body);
	CHECK(buffer_queue_len(dst) == 0);
	buffer_queue_free(src);
	buffer_queue_free(dst);

	posts = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
		MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	CHECK(posts != MAP_FAILED);
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(listener >= 0);
	struct sockaddr_in addr = {.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	CHECK(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	CHECK(listen(listener, 4) == 0);
	socklen_t addr_len = sizeof(addr);
	CHECK(getsockname(listener, (struct sockaddr *)&addr, &addr_len) == 0);
	server_pid = fork();
	CHECK(server_pid >= 0);
	if (!server_pid)
		serve(listener);
	atexit(cleanup);
	alarm(15);
	log_set_level(-1);
	loop = ev_loop_new(0);
	CHECK(loop != NULL);
	CHECK(eio_init(eio_notify, eio_notify) == 0);
	ev_timer poll;
	ev_timer_init(&poll, poll_eio, 0, 0.005);
	ev_timer_start(loop, &poll);
	struct c2 *c2 = c2_new(loop);
	CHECK(c2 != NULL);
	test_c2 = c2;
	char uri[128];
	snprintf(uri, sizeof(uri), "http://127.0.0.1:%u/test/|--ua test-agent",
		ntohs(addr.sin_port));
	CHECK(c2_add_transport_uri(c2, uri) == 0);
	snprintf(uri, sizeof(uri), "http://127.0.0.1:%u/backup/", ntohs(addr.sin_port));
	CHECK(c2_add_transport_uri(c2, uri) == 0);
	c2_set_cbs(c2, NULL, NULL, on_event, NULL);
	CHECK(c2_start(c2) == 0);
	ev_run(loop, 0);
	CHECK(drained == 1);
	int status;
	CHECK(waitpid(server_pid, &status, 0) == server_pid);
	server_pid = 0;
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	c2_free(c2);

	/* Teardown can race an outstanding libeio HTTP request. */
	server_pid = fork();
	CHECK(server_pid >= 0);
	if (!server_pid)
		serve_cancellation(listener);
	cancelled_c2 = c2_new(loop);
	CHECK(cancelled_c2 != NULL);
	CHECK(c2_add_transport_uri(cancelled_c2, uri) == 0);
	CHECK(c2_start(cancelled_c2) == 0);
	ev_run(loop, 0);
	CHECK(cancelled && !cancelled_c2);
	CHECK(waitpid(server_pid, &status, 0) == server_pid);
	server_pid = 0;
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(listener);
	ev_timer_stop(loop, &poll);
	ev_loop_destroy(loop);
	alarm(0);
	puts("HTTP drain and retry checks passed");
	return 0;
}
