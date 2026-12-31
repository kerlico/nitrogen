/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#include <gmssl/rand.h>

#if defined(__APPLE__)
#include <stdlib.h>

int rand_bytes(uint8_t *buf, size_t len)
{
    if (!buf || !len) {
        return -1;
    }
    arc4random_buf(buf, len);
    return 1;
}
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

int rand_bytes(uint8_t *buf, size_t len)
{
    if (!buf || !len) {
        return -1;
    }
    int flags = O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open("/dev/urandom", flags);
    if (fd < 0) {
        return -1;
    }
    size_t done = 0;
    while (done < len) {
        ssize_t r = read(fd, buf + done, len - done);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (r == 0) {
            close(fd);
            return -1;
        }
        done += (size_t)r;
    }
    close(fd);
    return 1;
}
#endif
