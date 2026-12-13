
#define _GNU_SOURCE

#include "detector.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>

#define MAX_FILE_SIZE (1024 * 1024)

/* Calculate Shannon entropy of a buffer */
double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0) {
        return 0.0;
    }

    size_t frequency[256] = {0};

    for (size_t i = 0; i < len; i++) {
        frequency[buf[i]]++;
    }

    double entropy = 0.0;

    for (int i = 0; i < 256; i++) {
        if (frequency[i] > 0) {
            double probability = (double)frequency[i] / len;

            entropy -= probability * log2(probability);
        }
    }

    return entropy;
}

/* Check whether a file has high entropy */
int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);

    if (fd == -1) {
        return -1;
    }

    struct stat st;

    if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buffer = malloc(MAX_FILE_SIZE);

    if (buffer == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < MAX_FILE_SIZE) {
        ssize_t n = read(fd, buffer + total,
                         MAX_FILE_SIZE - total);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }

            free(buffer);
            close(fd);
            return -1;
        }

        if (n == 0) {
            break;
        }

        total += (size_t)n;
    }

    close(fd);

    if (total == 0) {
        free(buffer);
        return 0;
    }

    double entropy = shannon_entropy(buffer, total);

    free(buffer);

    if (entropy >= threshold) {
        return 1;
    }

    return 0;
}

/* Scan regular files directly inside a directory */
size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0) {
        return 0;
    }

    DIR *dp = opendir(dir);

    if (dp == NULL) {
        return 0;
    }

    size_t count = 0;
    size_t dir_len = strlen(dir);
    int need_slash = (dir_len > 0 && dir[dir_len - 1] != '/');

    struct dirent *entry;

    while (count < max && (entry = readdir(dp)) != NULL) {

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        struct stat st;

        if (fstatat(dirfd(dp), entry->d_name,
                    &st, AT_SYMLINK_NOFOLLOW) == -1) {
            continue;
        }

        if (!S_ISREG(st.st_mode)) {
            continue;
        }

        size_t name_len = strlen(entry->d_name);

        if (dir_len > SIZE_MAX - name_len - 2) {
            continue;
        }

        size_t path_len = dir_len + need_slash + name_len + 1;

        char *full_path = malloc(path_len);

        if (full_path == NULL) {
            continue;
        }

        snprintf(full_path, path_len, "%s%s%s",
                 dir, need_slash ? "/" : "", entry->d_name);

        int result = looks_encrypted(full_path, threshold);

        if (result == 1) {
            flagged[count] = full_path;
            count++;
        } else {
            free(full_path);
        }
    }

    closedir(dp);

    return count;
}

