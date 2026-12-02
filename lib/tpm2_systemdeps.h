/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef SYSTEM_H
#define SYSTEM_H

#if defined __FreeBSD__ || defined __DragonFly__
# include <sys/endian.h>
#elif defined _WIN32
/* No <endian.h> on Windows; all Windows targets are little-endian. */
# if defined __BYTE_ORDER__ && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#  error "big-endian Windows targets are not supported"
# endif
# include <stdint.h>
# define htobe16(x) __builtin_bswap16((uint16_t)(x))
# define htobe32(x) __builtin_bswap32((uint32_t)(x))
# define htobe64(x) __builtin_bswap64((uint64_t)(x))
# define be16toh(x) __builtin_bswap16((uint16_t)(x))
# define be32toh(x) __builtin_bswap32((uint32_t)(x))
# define be64toh(x) __builtin_bswap64((uint64_t)(x))
# define htole16(x) ((uint16_t)(x))
# define htole32(x) ((uint32_t)(x))
# define htole64(x) ((uint64_t)(x))
# define le16toh(x) ((uint16_t)(x))
# define le32toh(x) ((uint32_t)(x))
# define le64toh(x) ((uint64_t)(x))
#else
# include <endian.h>
#endif

#endif
