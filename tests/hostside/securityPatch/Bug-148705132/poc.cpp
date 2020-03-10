/**
 * Copyright (C) 2020 The Android Open Source Project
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

#include <utils/Log.h>
#include <signal.h>
#include <string>

extern "C" {
#include <libexif/exif-data.h>
}

#include "../includes/common.h"

namespace std {

template <>
struct default_delete<ExifEntry> {
    inline void operator()(ExifEntry* entry) const { exif_entry_unref(entry); }
};

template <>
struct default_delete<ExifData> {
    inline void operator()(ExifData* data) const { exif_data_unref(data); }
};

template <>
struct default_delete<ExifMem> {
    inline void operator()(ExifMem* mem) const { exif_mem_unref(mem); }
};

} // namespace std

static void handler(int) {
    exit(EXIT_VULNERABLE);
}

int main() {
    signal(SIGABRT, handler);
    std::unique_ptr<ExifData> exif_data(exif_data_new());
    if (exif_data == nullptr) {
        return EXIT_FAILURE;
    }

    // Set MAKER_NOTE with actual data buffer (6 bytes) smaller than the
    // claimed size (sizeof(SHORT)*6).
    ExifIfd ifd = EXIF_IFD_EXIF;
    ExifTag tag = EXIF_TAG_MAKER_NOTE;
    exif_content_remove_entry(exif_data->ifd[ifd],
            exif_content_get_entry(exif_data->ifd[ifd], tag));
    std::unique_ptr<ExifMem> mem(exif_mem_new_default());
    if (mem.get() == nullptr) {
        ALOGE("%s: Allocate memory for exif entry failed", __FUNCTION__);
        return EXIT_FAILURE;
    }

    std::unique_ptr<ExifEntry> entry(exif_entry_new_mem(mem.get()));
    if (entry.get() == nullptr) {
        ALOGE("%s: Allocate memory for exif entry failed", __FUNCTION__);
        return EXIT_FAILURE;
    }

    entry->tag = tag;
    entry->format = EXIF_FORMAT_SHORT;
    entry->components = 6;
    entry->size = 6;
    entry->data = static_cast<unsigned char *> (exif_mem_alloc(mem.get(), entry->size));
    if (entry->data == nullptr) {
        ALOGE("%s: Allocate memory for exif entry failed", __FUNCTION__);
        return EXIT_FAILURE;
    }

    exif_content_add_entry(exif_data->ifd[ifd], entry.get());

    // Save data to an external buffer
    unsigned char *exif_buffer = nullptr;
    unsigned int exif_buffer_size;
    exif_data_save_data(exif_data.get(), &exif_buffer, &exif_buffer_size);
    if (exif_buffer == nullptr) {
        return EXIT_FAILURE;
    }
    free(exif_buffer);

    return EXIT_SUCCESS;
}
