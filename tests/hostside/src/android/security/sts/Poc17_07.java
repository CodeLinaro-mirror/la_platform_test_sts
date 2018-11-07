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

package android.security.sts;

import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.log.LogUtil.CLog;

@RootPermissionTest
public class Poc17_07 extends SecurityTestCase {

   /**
     *  b/72325758
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    public void testPocCVE_2017_0326() throws Exception {
      if(containsDriver(getDevice(), "/sys/devices/platform/host1x/tegradc.0/enable")
        && containsDriver(getDevice(), "/sys/kernel/debug/tegra_dsi/read_panel")){
      enableAdbRoot(getDevice());
      AdbUtils.runPoc("CVE-2017-0326", getDevice(), 120);
      // CTS begins the next test before device finishes rebooting,
      // sleep to allow time for device to reboot.
      Thread.sleep(60000);
      }
    }

    /**
     * b/36385715
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    public void testPocCVE_2017_0701() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.pushResource("/CVE-2017-0701.bin", "/data/local/tmp/CVE-2017-0701.bin",
                getDevice());
        try (AutoCloseable mallocDebug =
                AdbUtils.withLibcMallocDebug("", "rear_guard", getDevice())) {
            if (mallocDebug == null) {
                CLog.e("Could not enable malloc debug!");
            } else {
                AdbUtils.runCommandLine("logcat -c" , getDevice());
                AdbUtils.runPocNoOutput("CVE-2017-0701", getDevice(), 30);
                String logcatOut = AdbUtils.runCommandLine("logcat -d", getDevice());
                assertNotMatchesMultiLine("HAS A CORRUPTED REAR GUARD", logcatOut);
            }
        }
    }
 }
