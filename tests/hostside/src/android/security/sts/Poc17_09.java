/**
 * Copyright (C) 2017 The Android Open Source Project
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
public class Poc17_09 extends SecurityTestCase {

    /**
     *  b/33039685
     */
    @RootPermissionTest
    public void testPocCVE_2017_10997() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/sys/kernel/debug/pci-msm/")) {
          AdbUtils.runPocNoOutput("Bug-33039685", getDevice(), 60);
        }
    }

    /**
     *  b/35676417
     */
    @RootPermissionTest
    public void testPocCVE_2017_12146() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/sys/devices/soc/7544000.qcom,sps-dma/driver_override")) {
          AdbUtils.runPocNoOutput("Bug-35676417", getDevice(), 60);
        }
    }

    /**
     *  b/35644812
     */
    @RootPermissionTest
    public void testPocCVE_2017_0794() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/sg0")) {
          AdbUtils.runPocNoOutput("Bug-35644812", getDevice(), 60);
        }
    }

    /**
     * b/36492827
     */
    @RootPermissionTest
        public void testPocCVE_2017_9702() throws Exception {
     enableAdbRoot(getDevice());
      if (containsDriver(getDevice(), "/dev/v4l-subdev*")) {
        getDevice().executeShellCommand("rm /sys/fs/pstore/*");
        AdbUtils.runPocNoOutput("Bug-36492827", getDevice(), 60);
        boolean notAvailable = getDevice().waitForDeviceNotAvailable(120_000); // 2 minutes
        if (!notAvailable) {
          getDevice().nonBlockingReboot(); // NSI bug b/116507244 causes instability.
        }
        getDevice().waitForDeviceAvailable(120_000); // 2 minutes
        updateKernelStartTime();
        String ramoopsOut = getDevice().executeShellCommand("cat /sys/fs/pstore/console-ramoops");
        assertNotMatchesMultiLine("Unable to handle kernel NULL pointer dereference", ramoopsOut);
        getDevice().executeShellCommand("rm /sys/fs/pstore/*");
      }
    }

    /**
     * b/38340117
     */
    @RootPermissionTest
    public void testPocCVE_2017_0779() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("logcat -c", getDevice());
        AdbUtils.runPoc("Bug-38340117", getDevice(), 30);
        String logcatOutput = AdbUtils.runCommandLine("logcat -d", getDevice());
        assertNotMatches("[\\s\\n\\S]*Fatal signal 11 \\(SIGSEGV\\)" +
                         "[\\s\\n\\S]*>>> /system/bin/" +
                         "audioserver <<<[\\s\\n\\S]*", logcatOutput);
    }

    /**
     * b/34621073
     */
    @RootPermissionTest
    public void testPocCve_2017_0756() throws Exception {
        enableAdbRoot(getDevice());
        try (AutoCloseable mallocDebug =
                AdbUtils.withLibcMallocDebug("mediaserver", "backtrace guard", getDevice())) {
            if (mallocDebug == null) {
                CLog.e("Could not restart the media server!");
            } else {
                AdbUtils.runCommandLine("logcat -c" , getDevice());
                AdbUtils.runPocNoOutput("CVE-2017-0756", getDevice(), 60);
                String logcatOut = AdbUtils.runCommandLine("logcat -d", getDevice());
                assertNotMatchesMultiLine("HAS A CORRUPTED REAR GUARD", logcatOut);
                assertNotMatchesMultiLine("Fatal signal 11 \\(SIGSEGV\\).*" +
                        ">>> /system/bin/mediaserver <<<", logcatOut);

            }
        }
    }

    /**
     *  b/37901268
     */
    @RootPermissionTest
    public void testPocCVE_2017_6214() throws Exception {
        enableAdbRoot(getDevice());
        assertFalse("VULNERABLE EXIT CODE FOUND",
                    AdbUtils.runPocCheckExitCode("CVE-2017-6214", getDevice(), 60));
    }

    /**
     * b/37567102
     */
    @RootPermissionTest
    public void testPocCVE_2017_11040() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/devices/virtual/graphics/fb1/edid")){
          boolean out = AdbUtils.runPocCheckExitCode("Bug-37567102", getDevice(), 60);
          // Poc corrupts a device node, reboot to repair
          AdbUtils.runCommandLine("reboot", getDevice());
          getDevice().waitForDeviceAvailable(120*1000);
          updateKernelStartTime();
          assertFalse("VULNERABLE EXIT CODE FOUND", out);
        }
    }

    /**
     * b/62379525
     */
    @RootPermissionTest(minPatchLevel = "2017-09")
    public void testPocCVE_2017_8251() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c" , getDevice());
        AdbUtils.runPoc("CVE-2017-8251", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());

        // relying on dmesg output since we don't have any other signal or error code
        // to distinguish pass/fail scenarios
        assertMatches("[\\s\\n\\S]*invalid num_streams[\\s\\n\\S]*", dmesgOut);
    }
}