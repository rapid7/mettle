#include "../src/base_inject.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #expr, strerror(errno)); \
    exit(1); } } while (0)

static void check_release(int marker, int expected_errno)
{
    int ready[2], release[2], status;
    CHECK(pipe(ready) == 0 && pipe(release) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(ready[0]); close(release[1]);
        struct migrate_channel channel = {ready[1], release[0]};
        int rc = migrate_child_wait(&channel);
        _exit(expected_errno ? !(rc == -1 && errno == expected_errno) : rc != 0);
    }
    close(ready[1]); close(release[0]);
    CHECK(migrate_wait_ready(ready[0], 1000) == 0);
    close(ready[0]);
    CHECK(waitpid(child, &status, WNOHANG) == 0);
    if (marker == 1) CHECK(migrate_release(release[1]) == 0);
    else {
        if (marker >= 0) {
            unsigned char value = marker;
            CHECK(write(release[1], &value, sizeof(value)) == sizeof(value));
        }
        close(release[1]);
    }
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void)
{
    alarm(15);
    signal(SIGPIPE, SIG_IGN);
    check_release(1, 0);
    check_release(2, ECANCELED);
    check_release(-1, EPIPE);
    int ready[2], release[2];
    CHECK(pipe(ready) == 0 && pipe(release) == 0);
    struct migrate_channel channel = {ready[1], release[0]};
    migrate_child_failed(&channel, EACCES);
    CHECK(migrate_wait_ready(ready[0], 1000) < 0 && errno == EACCES);
    close(ready[0]); close(release[1]);
    CHECK(pipe(ready) == 0);
    CHECK(migrate_wait_ready(ready[0], 1) < 0 && errno == ETIMEDOUT);
    close(ready[0]); close(ready[1]);
    puts("Migration readiness, release, cancellation and failure checks passed");
    return 0;
}
