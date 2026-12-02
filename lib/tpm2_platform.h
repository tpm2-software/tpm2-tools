/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef LIB_TPM2_PLATFORM_H_
#define LIB_TPM2_PLATFORM_H_

#include <stddef.h>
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
 * Reads one line from stdin. If stdin is a terminal (a console on
 * Windows), echo is turned off while reading, and the terminal state is
 * restored afterwards, also when the read is interrupted (SIGINT/SIGTERM
 * on POSIX, Ctrl+C/Ctrl+Break/close on Windows).
 *
 * The interface is the one of getline(3): *lineptr may be NULL or a
 * malloc()ed buffer of *n bytes, and is grown with realloc() as needed.
 * The newline, if any, is kept; on Windows a "\r\n" ending is returned
 * as "\n".
 *
 * @param lineptr
 *  The buffer for the line.
 * @param n
 *  The size of *lineptr.
 * @return
 *  The number of bytes read, or -1 on error or end of file. errno is
 *  that of the failed read (it is not meaningful at end of file).
 */
ssize_t tpm2_platform_read_password(char **lineptr, size_t *n);

#endif /* LIB_TPM2_PLATFORM_H_ */
