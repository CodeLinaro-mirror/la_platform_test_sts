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
import com.android.tradefed.log.LogUtil.CLog;

@RootPermissionTest
public class Poc17_05 extends SecurityTestCase {

    /**
     * b/33863909
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCve_2016_10288() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/flashLED/strobe")) {
            AdbUtils.runPocNoOutput("CVE-2016-10288", getDevice(), 60);
        }
     }

    /**
     * b/33899710
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCve_2016_10289() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/qcrypto/stats-1")) {
            AdbUtils.runPocNoOutput("CVE-2016-10289", getDevice(), 60);
        }
     }

    /**
     *  b/33898330
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCve_2016_10290() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/sys/kernel/debug/rmt_storage/info")) {
          AdbUtils.runPocNoOutput("CVE-2016-10290", getDevice(), 60);
        }
    }

    /**
     * b/34617444
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCve_2017_0594() throws Exception {
        enableAdbRoot(getDevice());
        try (AutoCloseable mallocDebug =
                AdbUtils.withLibcMallocDebug("mediaserver", "backtrace guard", getDevice())) {
            if (mallocDebug == null) {
                CLog.e("Could not restart the media server!");
            } else {
                AdbUtils.runCommandLine("logcat -c" , getDevice());
                AdbUtils.runPocNoOutput("CVE-2017-0594", getDevice(), 60);
                String logcatOut = AdbUtils.runCommandLine("logcat -d", getDevice());
                assertNotMatchesMultiLine("HAS A CORRUPTED REAR GUARD", logcatOut);
            }
        }
     }

    /**
     *  b/34327795
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCVE_2017_0624() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/proc/debugdriver/driverdump")) {
            AdbUtils.runPoc("CVE-2017-0624", getDevice(), 60);
        }
    }

    /**
     *  b/32094986
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCVE_2016_10283() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-10283", getDevice(), 60);
        // CTS begins the next test before device finishes rebooting,
        // sleep to allow time for device to reboot.
        Thread.sleep(60000);
    }

    /*
     *  b/32511682
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCVE_2017_0634() throws Exception {
        if(containsDriver(getDevice(), "/dev/touch_fwu")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2017-0634", getDevice(), 60);
            //Device restarts up to 50s after PoC finishes running
            Thread.sleep(60000);
        }
    }

    /**
     *  b/32402303
     */
     @RootPermissionTest(minPatchLevel = "2017-05")
      public void testPocCVE_2016_10284() throws Exception {
         if(containsDriver(getDevice(), "/dev/graphics/fb1")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPocNoOutput("CVE-2016-10284", getDevice(), 150);
         }
     }
    /**
     *  b/34515362
     */
     @RootPermissionTest(minPatchLevel = "2017-05")
      public void testPocCVE_2015_9004() throws Exception {
            enableAdbRoot(getDevice());
           assertFalse("VULNERABLE EXIT CODE FOUND", AdbUtils.runPocCheckExitCode("CVE-2015-9004", getDevice(), 60));
     }

    /**
     * b/35216793
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCVE_2017_0628() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev*")) {
          AdbUtils.runPocNoOutput("Bug-35216793", getDevice(), 60);
        }
    }

   /**
     *  b/34389303
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCVE_2017_0612() throws Exception {
        if (containsDriver(getDevice(), "/dev/qseecom")) {
            enableAdbRoot(getDevice());
            AdbUtils.runCommandLine("dmesg -c", getDevice());
            AdbUtils.runPocNoOutput("CVE-2017-0612", getDevice(), 60);
            String dmesg = AdbUtils.runCommandLine("dmesg", getDevice());
            assertNotMatchesMultiLine("QSEECOM: qseecom_mdtp_cipher_dip: error allocating", dmesg);
        }
    }

    /**
     * b/72459929
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCVE_2016_10294() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-10294", getDevice(), 350);
    }

}
