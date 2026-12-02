/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright 2026 Ahmed ARIF */
#ifndef _ROS_CI_H_
#define _ROS_CI_H_

#include <stddef.h>
#include <stdint.h>

typedef int (*CI_READ_FILE)(void *Context, uint64_t Offset, void *Buffer, size_t Length);

/* The caller supplies an immutable file and seconds since 1970 UTC. */
int CiVerifyMicrosoftImage(CI_READ_FILE Read, void *Context, uint64_t Size, uint64_t Now);
int CiHashFile(CI_READ_FILE Read, void *Context, uint64_t Size, unsigned char Digest[32]);
/* Hashes a PE image as signing leaves it unchanged: no CheckSum, certificate entry, certificate or trailing zeros. */
int CiCatalogImage(CI_READ_FILE Read, void *Context, uint64_t Size, uint64_t *Extent, unsigned char Digest[32]);

/* The Authenticode SHA-256 digest of a PE image, signed or not: what a catalog lists for it. */
int CiImageDigest(CI_READ_FILE Read, void *Context, uint64_t Size, unsigned char Digest[32]);

/* Called with the SHA-256 Authenticode digest of each PE image a catalog lists. */
typedef void (*CI_CATALOG_MEMBER)(void *Context, const unsigned char Digest[32]);

/* Verifies that a catalog (a CTL in PKCS#7 SignedData) is signed by Microsoft as code
 * signatures are, then reports its members. Returns 0 for a catalog that is not trusted. */
int CiVerifyMicrosoftCatalog(const unsigned char *Data, size_t Size, uint64_t Now, CI_CATALOG_MEMBER Member, void *Context);

/* Allocation is supplied by the kernel or the host test runner. */
void *CiAllocate(size_t Count, size_t Size);
void CiFree(void *Allocation);

#endif
