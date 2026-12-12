#ifndef METTLE_BASE_INJECT_H
#define METTLE_BASE_INJECT_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
#define METTLE_CAN_MIGRATE 1
#define METTLE_MIGRATE_TECHNIQUE 1
#if defined(__x86_64__)
#define METTLE_MIGRATE_ARCH 2
#else
#define METTLE_MIGRATE_ARCH 1
#endif

/* The stub receives the image, source PID, socket FD and channel in A/B/C/D.
 * The child reports a native int32 errno (zero means ready), then waits for
 * a byte on release_fd before starting its C2 loop. */
struct migrate_channel {
	int32_t ready_fd;
	int32_t release_fd;
};

int migrate(pid_t pid, uint32_t arch, const void *stub, size_t stub_len,
	const void *payload, size_t payload_len, int fd, int *release_fd);
int migrate_child_wait(const struct migrate_channel *channel);
void migrate_child_failed(const struct migrate_channel *channel, int error);
int migrate_release(int release_fd);
#endif

#endif
