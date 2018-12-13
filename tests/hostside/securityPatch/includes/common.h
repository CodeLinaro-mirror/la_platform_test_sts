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

#ifndef COMMON_H
#define COMMON_H

#include <time.h>
#define MAX_TEST_DURATION 300

// exit status code
#define EXIT_VULNERABLE 113

time_t start_timer(void);
int timer_active(time_t timer_started);
int kptr_leak(const char *str, size_t length);

time_t start_timer(){
  return time(NULL);
}

int timer_active(time_t timer_started){
  return time(NULL) < (timer_started + MAX_TEST_DURATION);
}

/**
 * Check for kptr pointer leaks.
 *
 * input:
 * str is a substring in the form of "0000000000000000".
 * length is the maximum length to search for.
 *
 * return -1 for invalid input
 * return 1 for leak detected (ffffffd3eda99100)
 * return 0 for no leak detected (0000000000000000)
 */
int kptr_leak(const char *str, size_t length) {
  // check that all values are '0'
  for (size_t i  = 0; i < length; i++) {
    char c = str[i];
    if (c == '0') {
      continue;
    }

    if (('1' < c && c < '9') || ('a' < c && c < 'f') || ('A' < c && c < 'F')) {
      return 1; // The current character is valid hexadecimal, meaning leaked.
    } else {
      // We reached the end of pointer string because there's an unexpected
      // character, like a whitespace.
      break;
    }
  }
  return 0;
}

#endif /* COMMON_H */

