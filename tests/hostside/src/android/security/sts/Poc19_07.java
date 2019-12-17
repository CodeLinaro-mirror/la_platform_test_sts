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

import static org.junit.Assert.assertTrue;

import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc19_07 extends SecurityTestCase {

  /**
   * Bug-131356202
   */
  @RootPermissionTest(minPatchLevel = "2019-07")
  @Test
  public void testPocBug_131356202() throws Exception {
    enableAdbRoot(getDevice());

    int status = AdbUtils.runPocGetExitStatus("Bug-131356202", getDevice(), 60);
    assertTrue("PoC returned exit status " + status, status == 0);
  }

    /**
     * CVE-2019-2330
     */
    @RootPermissionTest(minPatchLevel = "2019-07")
    @Test
    public void testPocCVE_2019_2330() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/ion")) {
            AdbUtils.runPocNoOutput("CVE-2019-2330", getDevice(), 60);
            getDevice().waitForDeviceNotAvailable(60_000);
        }
    }

    /**
     * CVE-2019-2346
     */
    @RootPermissionTest(minPatchLevel = "2019-07")
    @Test
    public void testPocCVE_2019_2346() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.enableWifi(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2019-2346", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine(
                "modem subsystem failure reason.*?WLAN host driver reinitiation completed",
                dmesgOut);
    }

    /**
     * CVE-2019-2328
     */
    @RootPermissionTest(minPatchLevel = "2019-07")
    @Test
    public void testPocCVE_2019_2328() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/msm_amrnb_in")) {
            AdbUtils.runPocNoOutput("CVE-2019-2328", getDevice(), 60);
        }
    }
}
