/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef LIB_TPM2_PLATFORM_H_
#define LIB_TPM2_PLATFORM_H_

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>

/**
 * Process start-up that differs between platforms. Call it first thing
 * in main(). On POSIX systems it does nothing.
 *
 * On Windows it switches stdin, stdout and stderr to binary mode, and
 * sets the process-wide default mode of open()/fopen() (which also
 * applies to libraries using the same C runtime) to binary. It also
 * reduces argv[0] to the bare program name
 * ("C:\x\tpm2_getrandom.exe" -> "tpm2_getrandom"), so that the
 * dispatch on the tool name works.
 *
 * @param argc
 *  The argc passed to main().
 * @param argv
 *  The argv passed to main(). argv[0] may be modified.
 */
void tpm2_platform_init(int argc, char *argv[]);

/**
 * Turns off echo on stdin if it is a terminal (a console on Windows),
 * and arranges for the terminal state to be restored if the process is
 * interrupted (SIGINT/SIGTERM on POSIX, Ctrl+C/Ctrl+Break/close on
 * Windows). Undo it with tpm2_platform_echo_restore().
 */
void tpm2_platform_echo_off(void);

/**
 * Restores the terminal state saved by tpm2_platform_echo_off().
 */
void tpm2_platform_echo_restore(void);

#ifdef _WIN32
/**
 * getline(3) for stdin, which the Windows C runtime does not have.
 * A "\r\n" ending is returned as "\n".
 */
ssize_t tpm2_platform_getline(char **lineptr, size_t *n);
#endif

/**
 * Reads one line from stdin with echo turned off (see
 * tpm2_platform_echo_off()).
 *
 * The interface is the one of getline(3): *lineptr may be NULL or a
 * malloc()ed buffer of *n bytes, and is grown with realloc() as needed.
 * The newline, if any, is kept; on Windows a "\r\n" ending is returned
 * as "\n".
 *
 * This is inline on purpose: the buffer is allocated by getline() and
 * freed by the caller, and keeping both in one translation unit lets
 * static analyzers (scan-build) follow it.
 *
 * @param lineptr
 *  The buffer for the line.
 * @param n
 *  The size of *lineptr.
 * @return
 *  The number of bytes read, or -1 on error or end of file. errno is
 *  that of the failed read (it is not meaningful at end of file).
 */
static inline ssize_t tpm2_platform_read_password(char **lineptr, size_t *n) {

    tpm2_platform_echo_off();
#ifdef _WIN32
    ssize_t ret = tpm2_platform_getline(lineptr, n);
#else
    ssize_t ret = getline(lineptr, n, stdin);
#endif
    int saved_errno = errno;
    tpm2_platform_echo_restore();
    errno = saved_errno;

    return ret;
}

#endif /* LIB_TPM2_PLATFORM_H_ */
