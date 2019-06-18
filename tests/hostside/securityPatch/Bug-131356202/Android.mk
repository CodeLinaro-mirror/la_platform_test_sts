# Copyright (C) 2019 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := Bug-131356202
LOCAL_SRC_FILES := main.cpp
LOCAL_MULTILIB := both
LOCAL_MODULE_STEM_32 := $(LOCAL_MODULE)32
LOCAL_MODULE_STEM_64 := $(LOCAL_MODULE)64
LOCAL_STATIC_LIBRARIES := \
    libbinderthreadstate \
    libbase \
    libhidlbase \
    libhidltransport \
    libhwbinder \
    libutils \
    android.hardware.cas@1.0 \
    android.hardware.graphics.bufferqueue@1.0 \
    android.hardware.graphics.bufferqueue@2.0 \
    android.hardware.graphics.common@1.0 \
    android.hardware.graphics.common@1.1 \
    android.hardware.graphics.common@1.2 \
    android.hardware.media@1.0 \
    android.hardware.media.bufferpool@2.0 \
    android.hardware.media.omx@1.0 \
    android.hardware.media.c2@1.0 \
    android.hardware.neuralnetworks@1.0 \
    android.hardware.neuralnetworks@1.1 \
    android.hardware.neuralnetworks@1.2 \

LOCAL_SHARED_LIBRARIES := \
    liblog \
    libcutils \
    libprocessgroup \
    libvndksupport

# Tag this module as a sts test artifact
LOCAL_COMPATIBILITY_SUITE := sts
LOCAL_CTS_TEST_PACKAGE := android.security.sts

LOCAL_ARM_MODE := arm
include $(BUILD_CTS_EXECUTABLE)
