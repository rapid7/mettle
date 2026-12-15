#include "base_inject.h"
#ifdef METTLE_CAN_MIGRATE
#include <errno.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>

static int read_with_timeout(int fd, void *data, size_t length, int timeout_ms)
{
	struct timespec start, now;
	unsigned char *dst = data;
	if (timeout_ms >= 0 && clock_gettime(CLOCK_MONOTONIC, &start) < 0)
		return -1;
	while (length) {
		int remaining = -1;
		if (timeout_ms >= 0) {
			if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
				return -1;
			long elapsed = (now.tv_sec - start.tv_sec) * 1000 +
				(now.tv_nsec - start.tv_nsec) / 1000000;
			if (elapsed >= timeout_ms) {
				errno = ETIMEDOUT;
				return -1;
			}
			remaining = timeout_ms - elapsed;
		}
		struct pollfd pfd = {.fd = fd, .events = POLLIN};
		int rc = poll(&pfd, 1, remaining);
		if (rc < 0 && errno == EINTR)
			continue;
		if (rc <= 0) {
			if (!rc)
				errno = ETIMEDOUT;
			return -1;
		}
		ssize_t count = read(fd, dst, length);
		if (count < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		if (count <= 0) {
			if (!count)
				errno = EPIPE;
			return -1;
		}
		dst += count;
		length -= count;
	}
	return 0;
}

static int write_status(int fd, int32_t status)
{
	ssize_t count;
	do {
		count = write(fd, &status, sizeof(status));
	} while (count < 0 && errno == EINTR);
	if (count != sizeof(status)) {
		if (count >= 0)
			errno = EIO;
		return -1;
	}
	return 0;
}

void migrate_child_failed(const struct migrate_channel *channel, int error)
{
	if (channel) {
		write_status(channel->ready_fd, error > 0 ? error : EIO);
		close(channel->ready_fd);
		close(channel->release_fd);
	}
}

int migrate_child_wait(const struct migrate_channel *channel)
{
	int rc = write_status(channel->ready_fd, 0);
	int saved_errno = errno;
	close(channel->ready_fd);
	if (!rc) {
		unsigned char release;
		/* The source may need to retry its final HTTP response. It owns the
		 * write end, so a release byte commits the handoff and EOF cancels it.
		 * A local deadline could kill a ready child before a queued success
		 * response reaches the controller. */
		rc = read_with_timeout(channel->release_fd, &release, 1, -1);
		if (!rc && release != 1) {
			errno = ECANCELED;
			rc = -1;
		}
		saved_errno = errno;
	}
	close(channel->release_fd);
	errno = saved_errno;
	return rc;
}

int migrate_release(int release_fd)
{
	const unsigned char release = 1;
	ssize_t count;
	do {
		count = write(release_fd, &release, sizeof(release));
	} while (count < 0 && errno == EINTR);
	int saved_errno = count < 0 ? errno : EIO;
	close(release_fd);
	if (count == sizeof(release))
		return 0;
	errno = saved_errno;
	return -1;
}

int migrate_wait_ready(int fd, int timeout_ms)
{
	int32_t status;
	if (read_with_timeout(fd, &status, sizeof(status), timeout_ms) < 0)
		return -1;
	if (status) {
		errno = status > 0 ? status : EIO;
		return -1;
	}
	return 0;
}

#endif
