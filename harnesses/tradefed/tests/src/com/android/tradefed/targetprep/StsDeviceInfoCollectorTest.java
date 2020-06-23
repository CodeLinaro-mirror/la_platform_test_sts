/*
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

package com.android.tradefed.targetprep;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/** Unit tests for {@link StsDeviceInfoCollector}. */
@RunWith(JUnit4.class)
public class StsDeviceInfoCollectorTest {

  private static final String BUILD_FP =
      "brand/product/device:rel.ease/main-id-enti.fier/id-enti.fier:type/tag1-tag2,tag3";
  private static final String DEFAULT_OVERRIDDEN_BUILD_FP =
      "brand/product/device:rel.ease/main-id-enti.fier/id-enti.fier:user/release-keys";

  @Test
  public void testEmptyFingerprint() throws Exception {
    String overrideFingerprint;
    try {
      overrideFingerprint = StsDeviceInfoCollector.overrideBuildFingerprint("", null, null);
    } catch (TargetSetupError e) {
      return;
    }
    Assert.fail(
        "Got fingerprint " + overrideFingerprint + " when there should have been an exception!");
  }

  @Test
  public void testInvalidFingerprint() throws Exception {
    String overrideFingerprint;
    try {
      overrideFingerprint =
          StsDeviceInfoCollector.overrideBuildFingerprint("a malformed string", null, null);
    } catch (TargetSetupError e) {
      return;
    }
    Assert.fail(
        "Got fingerprint " + overrideFingerprint + " when there should have been an exception!");
  }

  @Test
  public void testValidFingerprint_withoutBuildNumberOverride() throws Exception {
    String overrideFingerprint =
        StsDeviceInfoCollector.overrideBuildFingerprint(BUILD_FP, null, null);
    Assert.assertEquals(DEFAULT_OVERRIDDEN_BUILD_FP, overrideFingerprint);
  }

  @Test
  public void testValidFingerprint_withBuildNumberOverride() throws Exception {
    String overrideFingerprint =
        StsDeviceInfoCollector.overrideBuildFingerprint(BUILD_FP, null, "new_build_number");
    Assert.assertEquals(
        "brand/product/device:rel.ease/main-id-enti.fier/new_build_number:user/release-keys",
        overrideFingerprint);
  }

  @Test
  public void testValidFingerprint_withInvalidBuildNumberOverride() throws Exception {
    String overrideFingerprint =
        StsDeviceInfoCollector.overrideBuildFingerprint(BUILD_FP, null, "");
    Assert.assertEquals(DEFAULT_OVERRIDDEN_BUILD_FP, overrideFingerprint);
  }

  @Test
  public void testValidFingerprint_withBuildIdOverride() throws Exception {
    String overrideFingerprint =
        StsDeviceInfoCollector.overrideBuildFingerprint(BUILD_FP, "new_build_id", null);
    Assert.assertEquals(
        "brand/product/device:rel.ease/new_build_id/id-enti.fier:user/release-keys",
        overrideFingerprint);
  }

  @Test
  public void testValidFingerprint_withBuildIdNumberOverride() throws Exception {
    String overrideFingerprint =
        StsDeviceInfoCollector.overrideBuildFingerprint(
            BUILD_FP, "new_build_id", "new_build_number");
    Assert.assertEquals(
        "brand/product/device:rel.ease/new_build_id/new_build_number:user/release-keys",
        overrideFingerprint);
  }
}
