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

#include <utils/StrongPointer.h>
#include <binder/MemoryHeapBase.h>
#include <binder/MemoryBase.h>
#include <android/hardware/cas/1.0/IMediaCasService.h>
#include <android/hardware/cas/1.0/ICas.h>
#include <android/hardware/cas/native/1.0/IDescrambler.h>
#include <log/log.h>

#include <stdio.h>

using ::android::sp;
using ::android::MemoryHeapBase;
using ::android::MemoryBase;
using ::android::hardware::hidl_vec;
using ::android::hardware::hidl_memory;
using ::android::hardware::hidl_handle;
using ::android::hardware::hidl_string;
using ::android::hardware::Return;
using namespace android::hardware::cas::V1_0;
using namespace android::hardware::cas::native::V1_0;

#define CHECK(condition) \
    if (!(condition)) { \
        ALOGE("Check failed:\n\t" #condition "\n\tLine: %d\n", __LINE__); \
        return -1; \
    }

#define CLEARKEY_SYSTEMID (0xF6D8)

static const char *provisionStr =
    "{                                                   "
    "  \"id\": 21140844,                                 "
    "  \"name\": \"Test Title\",                         "
    "  \"lowercase_organization_name\": \"Android\",     "
    "  \"asset_key\": {                                  "
    "  \"encryption_key\": \"nezAr3CHFrmBR9R8Tedotw==\"  "
    "  },                                                "
    "  \"cas_type\": 1,                                  "
    "  \"track_types\": [ ]                              "
    "}                                                   ";

int main() {
    ////////////////////////////////////////
    // Prepare a valid descrambler object //
    ////////////////////////////////////////

    // The preparation code is based on
    // cts/tests/tests/media/src/android/media/cts/MediaCasTest.java

    sp<IMediaCasService> service = IMediaCasService::getService();
    CHECK(service != NULL);

    sp<ICas> cas = service->createPlugin(CLEARKEY_SYSTEMID, NULL);

    sp<IDescramblerBase> descramblerBase = service->createDescrambler(CLEARKEY_SYSTEMID);
    sp<IDescrambler> descrambler = IDescrambler::castFrom(descramblerBase);

    CHECK(cas->provision(provisionStr) == Status::OK);

    Status opensession_status;
    hidl_vec<uint8_t> descrambler_session;
    cas->openSession([&](Status status, const hidl_vec<uint8_t>& sessionId) {
            opensession_status = status;
            descrambler_session = sessionId;
            });
    CHECK(opensession_status == Status::OK);

    CHECK(descrambler->setMediaCasSession(descrambler_session) == Status::OK);


    ///////////////////////////////////////////
    // Prepare the parameters for descramble //
    ///////////////////////////////////////////

    // The size of the shared memory is 0x1000
    sp<MemoryHeapBase> heap = new MemoryHeapBase(0x1000);
    sp<MemoryBase> memory = new MemoryBase(heap, 0, 0x1000);
    native_handle_t* handle = native_handle_create(1, 0);
    handle->data[0] = heap->getHeapID();

    SharedBuffer src;
    // 0x100001000 will be treated as the size of the shared memory when performing
    // checks, but when running mmap the number would be treated as 32 bit and not
    // 64, so the actual size will be 0x1000
    src.heapBase = hidl_memory("ashmem", hidl_handle(handle), 0x100001000);

    DestinationBuffer dst;
    dst.type = BufferType::SHARED_MEMORY;
    dst.nonsecureMemory = src;

    hidl_vec<SubSample> subsamples;
    SubSample subsample_arr[] = {{ .numBytesOfClearData = 0, .numBytesOfEncryptedData = 0 }};
    subsamples.setToExternal(subsample_arr, 1);

    Status descramble_status;
    uint32_t bytes_written;
    hidl_string error;


    /////////////////////////////////////////////////////////////////////////
    // Copy 0x50 bytes from after the shared memory into the shared memory //
    /////////////////////////////////////////////////////////////////////////

    // The buffer is the entire shared memory + 0x50
    src.offset = 0;
    src.size = 0x1050;

    subsamples[0].numBytesOfClearData = 0x50; // Number of bytes to copy

    Return<void> ret = descrambler->descramble(
            ScramblingControl::UNSCRAMBLED, subsamples, src,
            0x1000, // Source offset, start copying from after the shared memory
            dst, 0,
            [&] (Status status, uint32_t bytesWritten, const hidl_string& detailedError) {
                descramble_status = status;
                bytes_written = bytesWritten;
                error = detailedError;
            });

    if (ret.isOk()) {
        return 113;
    }
    return 0;
}
