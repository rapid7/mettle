#ifndef METTLE_BASE_INJECT_H
#define METTLE_BASE_INJECT_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "process_inject.h"

/* Migration architecture IDs are shared with Framework's migration.rb. */
#ifdef METTLE_CAN_INJECT
#if defined(__x86_64__)
#define METTLE_MIGRATE_ARCH 2
#elif defined(__i386__)
#define METTLE_MIGRATE_ARCH 1
#elif defined(__aarch64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define METTLE_MIGRATE_ARCH 4
#elif defined(__arm__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define METTLE_MIGRATE_ARCH 3
#elif defined(__mips__) && _MIPS_SIM == _ABI64 && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define METTLE_MIGRATE_ARCH 7
#elif defined(__mips__) && _MIPS_SIM == _ABIO32 && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define METTLE_MIGRATE_ARCH 5
#elif defined(__mips__) && _MIPS_SIM == _ABIO32 && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define METTLE_MIGRATE_ARCH 6
#endif
#endif

#ifdef METTLE_MIGRATE_ARCH
#define METTLE_CAN_MIGRATE 1
#define METTLE_MIGRATE_TECHNIQUE 3

/* The child reports a native int32 errno (zero means ready), then waits for
 * a byte on release_fd before starting its C2 loop. */
struct migrate_channel {
	int32_t ready_fd;
	int32_t release_fd;
};

/* Framework's bootstrap receives a pointer to these four native-width words. */
struct migrate_bootstrap {
	unsigned long image;
	unsigned long entry;
	long transport_fd;
	unsigned long channel;
};

int migrate(pid_t pid, uint32_t arch, const void *stub, size_t stub_len,
	const void *payload, size_t payload_len, int fd, int *release_fd);
int migrate_child_wait(const struct migrate_channel *channel);
void migrate_child_failed(const struct migrate_channel *channel, int error);
int migrate_release(int release_fd);
int migrate_wait_ready(int fd, int timeout_ms);
#endif

#endif
