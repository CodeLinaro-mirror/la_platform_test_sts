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

package android.security.sts;

import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc18_12 extends SecurityTestCase {

  /**
   * CVE-2018-11960
   */
  @RootPermissionTest(minPatchLevel = "2018-12")
  @Test
  public void testPocCVE_2018_11960() throws Exception {
    enableAdbRoot(getDevice());
    AdbUtils.runCommandLine(
        "echo soc:qcom,sps > /sys/bus/platform/drivers/msm_sps/unbind", getDevice());
  }

    /**
     * CVE-2018-5868
     */
    @RootPermissionTest(minPatchLevel = "2018-12")
    @Test
    public void testPocCVE_2018_5868() throws Exception {
        enableAdbRoot(getDevice());
        if ((containsDriver(getDevice(), "/vendor/firmware_mnt/image/widevine*"))
                || (containsDriver(getDevice(), "/firmware/image/widevine*"))
                || (containsDriver(getDevice(), "/vendor/firmware/widevine*"))
                || (containsDriver(getDevice(), "/system/etc/firmware/widevine*"))) {
            String platform = AdbUtils.runCommandLine("getprop ro.board.platform", getDevice());
            platform = platform.trim().toLowerCase();
            AdbUtils.runPocAssertExitStatusNotVulnerable(
                    "CVE-2018-5868" + " " + platform, getDevice(), 60);
        }
    }
}
