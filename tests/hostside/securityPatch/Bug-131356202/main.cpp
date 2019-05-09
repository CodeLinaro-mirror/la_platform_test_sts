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
#define LOG_TAG "Bug-131356202"

#include <android/hardware/cas/1.0/IMediaCasService.h>
#include <android/hardware/media/c2/1.0/IComponentStore.h>
#include <android/hardware/media/omx/1.0/IOmx.h>
#include <android/hardware/neuralnetworks/1.2/IDevice.h>
#include <android/hidl/manager/1.0/IServiceManager.h>
#include <android/hidl/manager/1.2/IServiceManager.h>
#include <android-base/logging.h>
#include <hidl/ServiceManagement.h>

#include <iostream>

using ::android::hardware::hidl_array;
using ::android::hardware::hidl_string;
using ::android::hardware::hidl_vec;
using ::android::hardware::cas::V1_0::IMediaCasService;
using ::android::hardware::media::omx::V1_0::IOmx;
using ::android::hardware::media::c2::V1_0::IComponentStore;
using ::android::hardware::neuralnetworks::V1_2::IDevice;
using ::android::hidl::base::V1_0::IBase;
using ::android::hidl::manager::V1_0::IServiceManager;
using ::android::sp;

using InstanceDebugInfo = ::android::hidl::manager::V1_0::IServiceManager::InstanceDebugInfo;
using OperandTypeInformation = ::android::hardware::neuralnetworks::V1_2::Extension::OperandTypeInformation;

#define VULNERABLE _exit(113);

// Vuln requires random memory to be non-zero. Try many times to make sure
// we can capture this if it's possible.
static constexpr size_t TRY_TIMES = 50;

template <typename T, size_t start, size_t end>
void bytesAsBufferZero(const std::string& header, const T* t) {
    static_assert(start < sizeof(T), "");
    static_assert(end <= sizeof(T), "");

    const uint8_t* buf = reinterpret_cast<const uint8_t*>(t);

    for (size_t i = start; i < end; i++) {
        if (buf[i] != 0) {
            LOG(ERROR) << "Buffer not zero in " << header << " buf[" << i << "] = "
                       << static_cast<size_t>(buf[i]);
            std::cout << "Buffer not zero in " << header << " buf[" << i << "] = "
                      << static_cast<size_t>(buf[i]) << std::endl;
            VULNERABLE;
        }
    }
}

#define CHECK_ZERO(type, start, end, t) \
    bytesAsBufferZero<type, start, end>(#type, t)

#define CHECK_VEC(type, t) \
    CHECK_ZERO(hidl_vec<type>, 13, 16, t);
#define CHECK_STRING(t) \
    CHECK_ZERO(hidl_string, 13, 16, t);

void doBaseCheck(const sp<IBase>& base) {
    using ::android::hidl::base::V1_0::DebugInfo;

    base->interfaceDescriptor([](const hidl_string& descriptor) {
        CHECK_STRING(&descriptor);
    });
    base->getDebugInfo([](const DebugInfo& info) {
        CHECK_ZERO(DebugInfo, 4, 8, &info);
        CHECK_ZERO(DebugInfo, 20, 24, &info);
    });
    base->getHashChain([](const auto& chain) {
        using HashType = hidl_array<uint8_t, 32>;
        CHECK_VEC(HashType, &chain);
    });
}

void doManagerCheck(const sp<IServiceManager>& manager) {
    manager->debugDump([](const hidl_vec<InstanceDebugInfo>& infos) {
        CHECK_VEC(InstanceDebugInfo, &infos);
        for (const InstanceDebugInfo& info : infos) {
            CHECK_ZERO(InstanceDebugInfo, 36, 40, &info);
            CHECK_ZERO(InstanceDebugInfo, 60, 64, &info);
            CHECK_STRING(&info.interfaceName);
            CHECK_STRING(&info.instanceName);
        }
    });
    manager->list([](const hidl_vec<hidl_string>& list) {
        CHECK_VEC(hidl_string, &list);
        for (const hidl_string& item : list) {
            CHECK_STRING(&item);
        }
    });
}

void doCasCheck(const sp<IMediaCasService>& cas) {
    using ::android::hardware::cas::V1_0::HidlCasPluginDescriptor;

    cas->enumeratePlugins([](const hidl_vec<HidlCasPluginDescriptor>& descriptors) {
        CHECK_VEC(HidlCasPluginDescriptor, &descriptors);

        for (const HidlCasPluginDescriptor& desc : descriptors) {
            CHECK_ZERO(HidlCasPluginDescriptor, 4, 8, &desc);
        }
    });
}

void doOmxCheck(const sp<IOmx>& omx) {
    using ::android::hardware::graphics::bufferqueue::V1_0::IGraphicBufferProducer;
    using ::android::hardware::media::omx::V1_0::IGraphicBufferSource;

    using QueueBufferInput = IGraphicBufferProducer::QueueBufferInput;
    using QueueBufferOutput = IGraphicBufferProducer::QueueBufferOutput;

    omx->createInputSurface(
        [&] (auto /*status*/, const sp<IGraphicBufferProducer>& producer, const sp<IGraphicBufferSource>& /*source*/) {
            // error :(
            if (producer == nullptr) {
                std::cout << "[ WARN ] null producer from IOmx createInputSurface" << std::endl;
                return;
            }

            producer->queueBuffer(0 /*slot*/, QueueBufferInput{},
                [&](auto /*status*/, const QueueBufferOutput& output) {
                    CHECK_ZERO(QueueBufferOutput, 25, 32, &output);
                });
        });
}

void doNeuralNetworkCheck(const sp<IDevice>& device) {
    using ::android::hardware::neuralnetworks::V1_0::ErrorStatus;
    using ::android::hardware::neuralnetworks::V1_2::Extension;

    device->getSupportedExtensions(
        [&] (ErrorStatus status, const hidl_vec<Extension>& extensions) {
            if (status != ErrorStatus::NONE) {
                LOG(ERROR) << "Bad status getting nn extensions";
                _exit(1);
            }

            CHECK_VEC(Extension, &extensions);
            for (const Extension& extension : extensions) {
                for (const OperandTypeInformation& info : extension.operandTypes) {
                    CHECK_ZERO(OperandTypeInformation, 3, 4, &info);
                }
            }
        });
}

void doC2Check(const sp<IComponentStore>& c2) {
    using ComponentTraits = IComponentStore::ComponentTraits;
    using ::android::hardware::graphics::bufferqueue::V2_0::IGraphicBufferProducer;
    using ::android::hardware::media::c2::V1_0::Status;
    using ::android::hardware::media::c2::V1_0::IInputSurface;
    using ::android::hardware::media::c2::V1_0::StructDescriptor;

    using QueueBufferInput = IGraphicBufferProducer::QueueBufferInput;
    using QueueBufferOutput = IGraphicBufferProducer::QueueBufferOutput;

    c2->listComponents([&] (Status /*status*/, const hidl_vec<ComponentTraits>& traits) {
        CHECK_VEC(ComponentTraits, &traits);
        for (const ComponentTraits& trait : traits) {
            CHECK_ZERO(ComponentTraits, 28, 32, &trait);
        }
    });

    c2->createInputSurface([&] (Status /*status*/, const sp<IInputSurface>& surface) {
        if (surface == nullptr) {
            std::cout << "[ WARN ] null surface from IComponentStore createInputSurface" << std::endl;
            return;
        }

        sp<IGraphicBufferProducer> producer = surface->getGraphicBufferProducer();

        if (producer == nullptr) {
            std::cout << "[ WARN ] null producer from IInputSurface getGraphicBufferProducer" << std::endl;
            return;
        }

        producer->queueBuffer(0 /*slot*/, QueueBufferInput{},
            [&](auto /*status*/, const QueueBufferOutput& output) {
                CHECK_ZERO(QueueBufferOutput, 25, 32, &output);
            });
    });
}

template <typename T>
std::vector<sp<T>> getAllServices() {
    auto manager = ::android::hardware::defaultServiceManager1_2();
    if (manager == nullptr) {
        LOG(ERROR) << "Null manager impossible";
        VULNERABLE;
    }

    std::vector<sp<T>> results;
    manager->listManifestByInterface(T::descriptor, [&] (const auto& instanceNames) {
        for (const auto& instance : instanceNames) {
            sp<T> iface = T::getService(instance);
            if (iface == nullptr) {
                LOG(ERROR) << "Null interface impossible for declared instance: "
                    << T::descriptor << "/" << instance.c_str();
            }

            results.push_back(iface);
        }
    });

    return results;
}

int main() {
    sp<IServiceManager> manager = IServiceManager::getService();
    sp<IMediaCasService> cas = IMediaCasService::getService();
    sp<IOmx> omx = IOmx::getService();

    // framework supports any number of implementations
    std::vector<sp<IDevice>> nns = getAllServices<IDevice>();
    std::vector<sp<IComponentStore>> c2s = getAllServices<IComponentStore>();

    if (manager == nullptr) {
        LOG(ERROR) << "Null manager impossible.";
        VULNERABLE;
    }

    // hit many APIs many times since vuln is non-deterministic in some cases
    for (size_t i = 0; i < TRY_TIMES; i++) {
        doManagerCheck(manager);
        doBaseCheck(manager);

        if (cas != nullptr) {
            doCasCheck(cas);
            doBaseCheck(cas);
        }

        if (omx != nullptr) {
            doOmxCheck(omx);
            doBaseCheck(omx);
        }

        for (const sp<IDevice>& nn : nns) {
            doNeuralNetworkCheck(nn);
            doBaseCheck(nn);
        }

        for (const sp<IComponentStore>& c2 : c2s) {
            doC2Check(c2);
            doBaseCheck(c2);
        }
    }
    return 0;
}