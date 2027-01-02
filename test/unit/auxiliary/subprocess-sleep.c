// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

#define DEFAULT_SLEEP_SEC 10
#define MS_PER_SEC        1000

int main(int argc, char **argv) {
	unsigned int seconds = DEFAULT_SLEEP_SEC;
	if (argc > 1) {
		int parsed = atoi(argv[1]);
		if (parsed > 0) {
			seconds = (unsigned int)parsed;
		}
	}
	printf("sleeping\n");
	fflush(stdout);
#ifdef _WIN32
	Sleep(seconds * MS_PER_SEC);
#else
	sleep(seconds);
#endif
	return 0;
}
