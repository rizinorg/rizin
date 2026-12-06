// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_th.h>
#if HAVE_SHM_OPEN
#include <fcntl.h>
#include <unistd.h>
#endif
#if HAVE_FORK && !__WINDOWS__
#include <sys/wait.h>
#include <unistd.h>
#include <errno.h>
#endif
#if HAVE_HEADER_SYS_SHM_H && !__WINDOWS__
#include <sys/ipc.h>
#include <sys/shm.h>
#endif
#include "minunit.h"

#if HAVE_SHM_OPEN || HAVE_HEADER_LINUX_ASHMEM_H || __WINDOWS__
static bool test_rz_shm_basic(void) {
	RzShm *shm = rz_shm_new("rz_shm_test_area", true, 4096);
	mu_assert_notnull(shm, "shm_new");
	mu_assert_eq(rz_shm_get_size(shm), 4096, "shm size matches");

	ut8 write_buf[] = "Hello Shared Memory!";
	int written = rz_shm_write(shm, 0, write_buf, sizeof(write_buf));
	mu_assert_eq(written, (int)sizeof(write_buf), "written count");

	ut8 read_buf[sizeof(write_buf)] = { 0 };
	int read_bytes = rz_shm_read(shm, 0, read_buf, sizeof(read_buf));
	mu_assert_eq(read_bytes, (int)sizeof(write_buf), "read count");
	mu_assert_streq((char *)read_buf, (char *)write_buf, "data read matches");

	mu_assert_eq(rz_shm_read(shm, 4096, read_buf, 1), 0, "read at end transfers zero bytes");
	mu_assert_eq(rz_shm_write(shm, 4096, write_buf, 1), 0, "write at end transfers zero bytes");

	mu_assert_eq(rz_shm_read(shm, UT64_MAX, read_buf, 2), -1, "read offset cannot wrap");
	mu_assert_eq(rz_shm_write(shm, UT64_MAX, write_buf, 2), -1, "write offset cannot wrap");

	mu_assert_eq(rz_shm_write(shm, 4095, write_buf, 2), 1, "write stops at end");
	mu_assert_eq(rz_shm_read(shm, 4095, read_buf, 2), 1, "read stops at end");
	mu_assert_eq(read_buf[0], write_buf[0], "last byte matches");

	rz_shm_free(shm);
	rz_shm_unlink("rz_shm_test_area");
	mu_end;
}

static bool test_rz_shm_zero_size(void) {
	RzShm *shm = rz_shm_new("rz_shm_zero_test", true, 0);
	mu_assert_null(shm, "new zero-size mapping fails");

	rz_shm_unlink("rz_shm_zero_test");
	mu_end;
}

static bool test_rz_shm_lifecycle(void) {
	RzShm *shm = rz_shm_new("rz_shm_lifecycle_test", true, 1024);
	mu_assert_notnull(shm, "shm_new");

	mu_assert_eq(rz_shm_close(shm), 0, "close succeeds");
	mu_assert_eq(rz_shm_get_size(shm), 0, "close resets size");

	ut8 tmp[10] = { 0 };
	mu_assert_eq(rz_shm_read(shm, 0, tmp, 5), -1, "read after close fails");
	mu_assert_eq(rz_shm_write(shm, 0, tmp, 5), -1, "write after close fails");

	mu_assert_eq(rz_shm_close(shm), 0, "double close is noop");

	rz_shm_free(shm);
	rz_shm_free(NULL);
	rz_shm_unlink("rz_shm_lifecycle_test");
	mu_end;
}

#if HAVE_SHM_OPEN || __WINDOWS__
static bool test_rz_shm_readonly(void) {
	RzShm *shm = rz_shm_new("rz_shm_readonly_test", true, 1024);
	mu_assert_notnull(shm, "create mapping");

	ut8 byte = 0x5a;
	mu_assert_eq(rz_shm_write(shm, 0, &byte, 1), 1, "write initial data");

	RzShm *client = rz_shm_new("rz_shm_readonly_test", false, 0);
	mu_assert_notnull(client, "open existing mapping with inferred size");
	mu_assert("inferred size covers mapping", rz_shm_get_size(client) >= 1024);

	byte = 0;
	mu_assert_eq(rz_shm_read(client, 0, &byte, 1), 1, "read-only client can read");
	mu_assert_eq(byte, 0x5a, "read-only data matches");

	mu_assert_eq(rz_shm_write(client, 0, &byte, 1), -1, "read-only client cannot write");

	rz_shm_free(client);
	rz_shm_free(shm);
	rz_shm_unlink("rz_shm_readonly_test");
	mu_end;
}

#if HAVE_FORK && !__WINDOWS__
static bool test_rz_shm_process(void) {
	const char *name = "rz_shm_process_test";
	RzShm *shm = rz_shm_new(name, true, 1024);
	mu_assert_notnull(shm, "create mapping");

	mu_assert_eq(rz_shm_write(shm, 0, (const ut8 *)"parent_msg", 11), 11, "parent write");

	int child = rz_sys_fork();
	mu_assert("fork succeeds", child >= 0);
	if (!child) {
		// Open a separate mapping after releasing the inherited mapping.
		rz_shm_free(shm);
		RzShm *client = rz_shm_new(name, true, 0);
		if (!client) {
			_exit(1);
		}

		ut8 buf[16] = { 0 };
		bool ok = rz_shm_read(client, 0, buf, 11) == 11 &&
			!strcmp((char *)buf, "parent_msg") &&
			rz_shm_write(client, 0, (const ut8 *)"child_msg", 10) == 10;

		rz_shm_free(client);
		_exit(ok ? 0 : 1);
	}

	int status = 0;
	int waited;
	do {
		waited = waitpid(child, &status, 0);
	} while (waited < 0 && errno == EINTR);
	mu_assert_eq(waited, child, "wait for child");
	mu_assert("child exits successfully", WIFEXITED(status) && WEXITSTATUS(status) == 0);

	ut8 buf[16] = { 0 };
	mu_assert_eq(rz_shm_read(shm, 0, buf, 10), 10, "parent reads child write");
	mu_assert_streq((char *)buf, "child_msg", "child changes are shared across processes");

	rz_shm_free(shm);
	rz_shm_unlink(name);
	mu_end;
}
#else
static void *thread_consumer(void *arg) {
	RzShm *shm = rz_shm_new((const char *)arg, false, 1024);
	if (!shm) {
		return "failed to open";
	}

	ut8 buf[16] = { 0 };
	int bytes = rz_shm_read(shm, 0, buf, 11);

	rz_shm_free(shm);

	if (bytes != 11) {
		return "read size mismatch";
	}
	return strcmp((char *)buf, "parent_msg") ? "message mismatch" : "OK";
}

static bool test_rz_shm_thread(void) {
	char name[] = "rz_shm_thread_test";
	RzShm *shm = rz_shm_new(name, true, 1024);
	mu_assert_notnull(shm, "shm_new");

	mu_assert_eq(rz_shm_write(shm, 0, (const ut8 *)"parent_msg", 11), 11, "parent write");

	RzThread *th = rz_th_new(thread_consumer, name);
	mu_assert_notnull(th, "rz_th_new");
	rz_th_wait(th);
	mu_assert_streq(rz_th_get_retv(th), "OK", "thread consumer reads shared mapping");
	rz_th_free(th);

	rz_shm_free(shm);
	rz_shm_unlink(name);
	mu_end;
}
#endif
#endif

#if HAVE_SHM_OPEN
static bool test_rz_shm_failed_constructor(void) {
	int stdin_flags = fcntl(STDIN_FILENO, F_GETFD);
	RzShm *shm = rz_shm_new("rz_shm_invalid_size_test", true, SIZE_MAX);
	mu_assert_null(shm, "invalid size fails before opening a descriptor");
	mu_assert_eq(fcntl(STDIN_FILENO, F_GETFD), stdin_flags, "failed constructor preserves stdin");
	mu_end;
}

static bool test_rz_shm_readonly_size(void) {
	const char *name = "rz_shm_size_test";
	rz_shm_unlink(name);
	RzShm *shm = rz_shm_new(name, true, 1024);
	mu_assert_notnull(shm, "create mapping");

	RzShm *client = rz_shm_new(name, false, 0);
	mu_assert_notnull(client, "infer backing object size");
	size_t backing_size = rz_shm_get_size(client);
	rz_shm_free(client);

	// Some platforms round the backing object's size up to a page boundary.
	client = rz_shm_new(name, false, backing_size + 1);
	bool rejected = !client;

	rz_shm_free(client);
	rz_shm_free(shm);
	rz_shm_unlink(name);
	mu_assert_true(rejected, "read-only mapping cannot exceed backing object");
	mu_end;
}

static bool test_rz_shm_unlink(void) {
	const char *name = "rz_shm_unlink_test";
	RzShm *shm = rz_shm_new(name, true, 1024);
	mu_assert_notnull(shm, "create mapping");

	mu_assert_true(rz_shm_unlink(name), "unlink succeeds");
	mu_assert_false(rz_shm_unlink(name), "second unlink fails");

	RzShm *client = rz_shm_new(name, false, 1024);
	mu_assert_null(client, "new clients cannot connect after unlink");

	ut8 byte = 0x5a;
	mu_assert_eq(rz_shm_write(shm, 0, &byte, 1), 1, "existing mapping survives unlink");

	rz_shm_free(shm);
	mu_end;
}
#endif
#elif HAVE_HEADER_SYS_SHM_H
static bool test_rz_shm_sysv(void) {
	int id = shmget(IPC_PRIVATE, 1024, IPC_CREAT | 0600);
	mu_assert("create System V segment", id >= 0);

	char name[32];
	snprintf(name, sizeof(name), "%d", id);
	RzShm *shm = rz_shm_new(name, true, 0);
	mu_assert_notnull(shm, "attach System V segment");
	mu_assert_eq(rz_shm_get_size(shm), 1024, "actual System V segment size");

	ut8 byte = 0x5a;
	mu_assert_eq(rz_shm_write(shm, 0, &byte, 1), 1, "write System V segment");

	RzShm *client = rz_shm_new(name, false, 0);
	mu_assert_notnull(client, "attach read-only System V segment");
	byte = 0;
	mu_assert_eq(rz_shm_read(client, 0, &byte, 1), 1, "read System V segment");
	mu_assert_eq(byte, 0x5a, "System V data matches");

	mu_assert_eq(rz_shm_write(client, 0, &byte, 1), -1, "read-only System V client cannot write");

	rz_shm_free(client);
	rz_shm_free(shm);
	mu_assert_eq(shmctl(id, IPC_RMID, NULL), 0, "remove System V segment");
	mu_end;
}

#else

static bool test_rz_shm_unavailable(void) {
	mu_assert_null(rz_shm_new("rz_shm_test_area", true, 4096), "unsupported mapping fails");
	mu_assert_true(rz_shm_unlink("rz_shm_test_area"), "unsupported unlink is noop");
	mu_end;
}

#endif

int all_tests(void) {
#if HAVE_SHM_OPEN || HAVE_HEADER_LINUX_ASHMEM_H || __WINDOWS__
	mu_run_test(test_rz_shm_basic);
	mu_run_test(test_rz_shm_zero_size);
	mu_run_test(test_rz_shm_lifecycle);
#if HAVE_SHM_OPEN || __WINDOWS__
	mu_run_test(test_rz_shm_readonly);
#if HAVE_FORK && !__WINDOWS__
	mu_run_test(test_rz_shm_process);
#else
	mu_run_test(test_rz_shm_thread);
#endif
#endif

#if HAVE_SHM_OPEN
	mu_run_test(test_rz_shm_failed_constructor);
	mu_run_test(test_rz_shm_readonly_size);
	mu_run_test(test_rz_shm_unlink);
#endif
#elif HAVE_HEADER_SYS_SHM_H
	mu_run_test(test_rz_shm_sysv);
#else
	mu_run_test(test_rz_shm_unavailable);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
