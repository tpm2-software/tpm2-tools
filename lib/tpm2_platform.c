/* SPDX-License-Identifier: BSD-3-Clause */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <signal.h>
#include <termios.h>
#include <unistd.h>
#endif

#include "tpm2_platform.h"

#ifdef _WIN32

static void set_binary_mode(FILE *stream) {
    int fd = _fileno(stream);
    if (fd >= 0) {
        _setmode(fd, _O_BINARY);
    }
}

void tpm2_platform_init(int argc, char *argv[]) {

    /* TPM data goes through stdio and files; never translate LF <-> CRLF */
    _set_fmode(_O_BINARY);
    set_binary_mode(stdin);
    set_binary_mode(stdout);
    set_binary_mode(stderr);

    if (argc < 1 || !argv[0]) {
        return;
    }

    char *name = argv[0];
    for (char *p = argv[0]; *p; p++) {
        if (*p == '/' || *p == '\\') {
            name = p + 1;
        }
    }

    size_t len = strlen(name);
    if (len > 4 && _stricmp(name + len - 4, ".exe") == 0) {
        name[len - 4] = '\0';
    }

    argv[0] = name;
}

static HANDLE console_in;
static DWORD console_mode;

static BOOL WINAPI console_restore(__attribute__((unused)) DWORD ctrl_type) {
    SetConsoleMode(console_in, console_mode);
    /*
     * Let the default handler terminate the process. Returning TRUE to
     * only abort the read would race with the main thread: the handler
     * runs in its own thread, possibly after the read has returned and
     * this handler has been removed again.
     */
    return FALSE;
}

/* getline(3) for stdin, also turning a "\r\n" ending into "\n" */
static ssize_t read_line(char **lineptr, size_t *n) {

    if (!*lineptr || *n == 0) {
        char *tmp = realloc(*lineptr, 128);
        if (!tmp) {
            return -1;
        }
        *lineptr = tmp;
        *n = 128;
    }

    size_t len = 0;
    int c;
    while ((c = fgetc(stdin)) != EOF) {
        if (len + 2 > *n) {
            size_t new_size = *n * 2;
            char *tmp = realloc(*lineptr, new_size);
            if (!tmp) {
                return -1;
            }
            *lineptr = tmp;
            *n = new_size;
        }
        if (c == '\n' && len > 0 && (*lineptr)[len - 1] == '\r') {
            len--;
        }
        (*lineptr)[len++] = (char) c;
        if (c == '\n') {
            break;
        }
    }

    if (len == 0) {
        return -1;
    }

    (*lineptr)[len] = '\0';
    return (ssize_t) len;
}

ssize_t tpm2_platform_read_password(char **lineptr, size_t *n) {

    console_in = GetStdHandle(STD_INPUT_HANDLE);
    bool is_console = GetConsoleMode(console_in, &console_mode);
    if (is_console) {
        SetConsoleCtrlHandler(console_restore, TRUE);
        SetConsoleMode(console_in, console_mode & ~ENABLE_ECHO_INPUT);
    }

    ssize_t ret = read_line(lineptr, n);
    int saved_errno = errno;

    if (is_console) {
        SetConsoleMode(console_in, console_mode);
        SetConsoleCtrlHandler(console_restore, FALSE);
    }

    errno = saved_errno;
    return ret;
}

#else /* _WIN32 */

void tpm2_platform_init(__attribute__((unused)) int argc,
                        __attribute__((unused)) char *argv[]) {
}

static struct termios old;

/* When the program is interrupted while waiting for the password,
 * restore the old termios state (with ICANON and ECHO) */
static void signal_termio_restore(__attribute__((unused)) int signumber) {
    tcsetattr (STDIN_FILENO, TCSANOW, &old);
}

ssize_t tpm2_platform_read_password(char **lineptr, size_t *n) {

    struct termios new;
    tcgetattr (STDIN_FILENO, &old);
    new = old;
    new.c_lflag &= ~(ICANON | ECHO);

    struct sigaction signal_action;
    memset (&signal_action, 0, sizeof signal_action);
    signal_action.sa_handler = signal_termio_restore;
    sigaction (SIGTERM, &signal_action, NULL);
    sigaction (SIGINT, &signal_action, NULL);
    tcsetattr (STDIN_FILENO, TCSANOW, &new);

    ssize_t ret = getline(lineptr, n, stdin);
    int saved_errno = errno;

    tcsetattr (STDIN_FILENO, TCSANOW, &old);
    signal_action.sa_handler = SIG_DFL;
    sigaction (SIGTERM, &signal_action, NULL);
    sigaction (SIGINT, &signal_action, NULL);

    errno = saved_errno;
    return ret;
}

#endif /* _WIN32 */
