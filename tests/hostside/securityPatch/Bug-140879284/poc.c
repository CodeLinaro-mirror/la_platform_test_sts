/**
 * Copyright (C) 2019 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Bug-140879284
 *
 * Test finds the location of the zram swap file. Zram swap file must
 * be present in /data/per_boot/ to be properly secured.
 */

#include <errno.h>
#include <fcntl.h>
#include <linux/fscrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "../includes/common.h"

#define ZRAM0_BACKING_DEV "/sys/block/zram0/backing_dev"
#define LOOP_BACKING_FILE "/sys/block/loop%d/loop/backing_file"
#define PATH_BUF_SIZE 64

int get_encryption_policy(const char* filepath,
                          struct fscrypt_get_policy_ex_arg* arg) {
  int ret;
  int fd;
  memset(arg, 0, sizeof(*arg));
  arg->policy_size = sizeof(arg->policy);
  fd = open(filepath, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return -1;
  }

  ret = ioctl(fd, FS_IOC_GET_ENCRYPTION_POLICY_EX, arg);
  if (ret != 0 && errno == ENOTTY) {
    // Handle old kernels that don't support FS_IOC_GET_ENCRYPTION_POLICY_EX
    ret = ioctl(fd, FS_IOC_GET_ENCRYPTION_POLICY, &arg->policy.v1);
  }
  close(fd);
  return ret;
}

int main() {
  int zram_bdev_fd;
  int loop_bfile_fd;
  int loop_dev = 0;
  int ret;
  char buf[PATH_BUF_SIZE];

  zram_bdev_fd = open(ZRAM0_BACKING_DEV, O_RDONLY);
  if (zram_bdev_fd < 0) {
    // Device does not support zram writeback
    return EXIT_SUCCESS;
  }

  memset(buf, 0x0, PATH_BUF_SIZE);
  ret = read(zram_bdev_fd, buf, PATH_BUF_SIZE - 1);
  if (ret < 0) {
    close(zram_bdev_fd);
    return EXIT_FAILURE;
  }
  close(zram_bdev_fd);

  if (!strncmp(buf, "none", 4)) {
    // Writeback is not enabled
    return EXIT_SUCCESS;
  }

  ret = sscanf(buf, "/dev/block/loop%d", &loop_dev);
  if (ret != 1) {
    // Writeback to a non-loop block device, probably an unencrypted partition
    return EXIT_VULNERABLE;
  }

  snprintf(buf, PATH_BUF_SIZE, LOOP_BACKING_FILE, loop_dev);
  loop_bfile_fd = open(buf, O_RDONLY);
  if (loop_bfile_fd < 0) {
    return EXIT_FAILURE;
  }

  memset(buf, 0x0, PATH_BUF_SIZE);
  ret = read(loop_bfile_fd, buf, PATH_BUF_SIZE);
  close(loop_bfile_fd);
  if (ret < 0) {
    return EXIT_FAILURE;
  }

  if (strncmp(buf, "/data/per_boot/", 15)) {
    return EXIT_VULNERABLE;
  }

  // Use the FS_IOC_GET_ENCRYPTION_POLICY_EX ioctl (falling back to
  // FS_IOC_GET_ENCRYPTION_POLICY) to verify that /data/per_boot and a system-DE
  // encrypted directory such as /data/app use different encryption policies

  struct fscrypt_get_policy_ex_arg arg_per_boot = {};
  struct fscrypt_get_policy_ex_arg arg_app = {};
  struct fscrypt_get_policy_ex_arg arg_misc = {};

  ret = get_encryption_policy("/data/per_boot/", &arg_per_boot);
  if (ret < 0) {
    return EXIT_FAILURE;
  }

  ret = get_encryption_policy("/data/app/", &arg_app);
  if (ret < 0) {
    return EXIT_FAILURE;
  }

  ret = get_encryption_policy("/data/misc/", &arg_misc);
  if (ret < 0) {
    return EXIT_FAILURE;
  }

  ret = memcmp(&arg_app, &arg_misc, sizeof(arg_app));
  if (ret != 0) {
    return EXIT_FAILURE;
  }

  ret = memcmp(&arg_per_boot, &arg_app, sizeof(arg_per_boot));
  if (ret == 0) {
    return EXIT_VULNERABLE;
  }

  return EXIT_SUCCESS;
}
