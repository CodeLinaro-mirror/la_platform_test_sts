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

import static org.junit.Assert.*;
import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc18_11 extends SecurityTestCase {

  /**
   * b/129556719
   */
  @RootPermissionTest(minPatchLevel = "2018-11")
  @Test
  public void testPocCVE_2018_5912() throws Exception {
    /**
     * Non StageFright test. Crash in video FW while playing video
     */
    getOomCatcher().setHighMemoryTest();
    enableAdbRoot(getDevice());
    AdbUtils.runCommandLine("dmesg -c", getDevice());
    AdbUtils.pushResource("/cve_2018_5912.mp4", "/sdcard/cve_2018_5912.mp4",
                          getDevice());
    getDevice().disableKeyguard();
    AdbUtils.runCommandLine(
        "am start -a android.intent.action.VIEW -t video/mp4 -d file:///sdcard/cve_2018_5912.mp4",
        getDevice());
    Thread.sleep(5000);
    String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
    getDevice().nonBlockingReboot(); //recover device from bad state
    getDevice().waitForDeviceAvailable(120_000);
    updateKernelStartTime();
    assertNotMatchesMultiLine(
        "msm_vidc.*SFR Message from FW: QC_IMAGE_VERSION_STRING=VIDEO", dmesgOut);
  }

  /**
   * CVE-2018-11904-2
   */
  @RootPermissionTest(minPatchLevel = "2018-11")
  @Test
  public void testPocCVE_2018_11904_2() throws Exception {
    enableAdbRoot(getDevice());
    assertTrue(AdbUtils.isWifiConnected(getDevice()));
    AdbUtils.runCommandLine("dmesg -c", getDevice());
    AdbUtils.runPocNoOutput("CVE-2018-11904-2", getDevice(), 60);
    String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
    assertNotMatchesMultiLine(
        "CVE-2018-11904-2.*SME timed out while retrieving statistics",
        dmesgOut);
  }

  /**
   * CVE-2018-11904-1
   */
  @RootPermissionTest(minPatchLevel = "2018-11")
  @Test
  public void testPocCVE_2018_11904_1() throws Exception {
    enableAdbRoot(getDevice());
    assertTrue(AdbUtils.isWifiConnected(getDevice()));
    AdbUtils.runCommandLine("dmesg -c", getDevice());
    AdbUtils.runPocNoOutput("CVE-2018-11904-1", getDevice(), 60);
    String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
    assertNotMatchesMultiLine(
        "CVE-2018-11904-1.*SME timed out while retrieving RSSI", dmesgOut);
  }

  /**
   * CVE-2018-11904-3
   */
  @RootPermissionTest(minPatchLevel = "2018-11")
  @Test
  public void testPocCVE_2018_11904_3() throws Exception {
    enableAdbRoot(getDevice());
    assertTrue(AdbUtils.isWifiConnected(getDevice()));
    AdbUtils.runCommandLine("dmesg -c", getDevice());
    AdbUtils.runPocNoOutput("CVE-2018-11904-3", getDevice(), 60);
    String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
    assertNotMatchesMultiLine(
        "CVE-2018-11904-3.*SME timed out while retrieving firmware status",
        dmesgOut);
  }

  /**
   * CVE-2018-11904-4
   */
  @RootPermissionTest(minPatchLevel = "2018-11")
  @Test
  public void testCVE_2018_11904_4() throws Exception {
    enableAdbRoot(getDevice());
    assertTrue(AdbUtils.isWifiConnected(getDevice()));
    AdbUtils.runCommandLine("dmesg -c", getDevice());
    AdbUtils.runPocNoOutput("CVE-2018-11904-4", getDevice(), 60);
    String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
    assertNotMatchesMultiLine(
        "CVE-2018-11904-4.*SME timed out while retrieving SNR", dmesgOut);
  }
}
