/**
 * Copyright (C) 2018 The Android Open Source Project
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
#define _GNU_SOURCE
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/timerfd.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include "../includes/common.h"

#define THREAD_NUM    2

pthread_t thread_id[THREAD_NUM+1] = { 0 };
int thread_ret[THREAD_NUM] = { 0 };
int fd;
struct itimerspec new_value;
struct ioctl_args {
  void* no_use;
  time_t test_started;
};

void* child_ioctl_0(void* arg_struct);
void* child_ioctl_0(void* arg_struct)
{
  struct ioctl_args *args = arg_struct;
  while (is_timer_expired(args->test_started)) {
    timerfd_settime(fd, 0x3, &new_value, NULL);
    timerfd_settime(fd, 0x0, &new_value, NULL);
  }
  return args->no_use;
}

int main(void)
{
  int i;
  struct ioctl_args args;
  args.no_use = NULL;
  args.test_started = start_timer();
  new_value.it_value.tv_sec = 0;
  new_value.it_value.tv_nsec = 0;
  new_value.it_interval.tv_sec = 0;
  new_value.it_interval.tv_nsec = 0;

  fd = timerfd_create(CLOCK_REALTIME, 0);

  for(i = 0; i < THREAD_NUM; i++) {
    thread_ret[i] = pthread_create(thread_id + i, NULL, child_ioctl_0, (void *)&args);
  }

  while (is_timer_expired(args.test_started)) {
    fd = timerfd_create(CLOCK_REALTIME, 0);
    usleep(5);
    close(fd);
  }
}
