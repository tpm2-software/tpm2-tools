/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef LIB_TPM2_PLATFORM_H_
#define LIB_TPM2_PLATFORM_H_

#include <stddef.h>
#include <sys/types.h>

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
