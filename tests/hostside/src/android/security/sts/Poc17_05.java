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
import static org.junit.Assert.*;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc17_05 extends SecurityTestCase {

    /**
     * b/33863909
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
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
    @Test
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
    @Test
    public void testPocCve_2016_10290() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/sys/kernel/debug/rmt_storage/info")) {
          AdbUtils.runPocNoOutput("CVE-2016-10290", getDevice(), 60);
        }
    }

    /**
     *  b/34327795
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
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
    @Test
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
    @Test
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
    @Test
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
     @Test
      public void testPocCVE_2015_9004() throws Exception {
           enableAdbRoot(getDevice());
           assertFalse("VULNERABLE EXIT CODE FOUND",
                       AdbUtils.runPocCheckExitCode("CVE-2015-9004", getDevice(), 60));
     }

    /**
     * b/35216793
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2017_0628() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev*")) {
          AdbUtils.runPocNoOutput("Bug-35216793", getDevice(), 60);
        }
    }

    /**
     * b/34088848
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2017_0606() throws Exception {
        if(containsDriver(getDevice(), "/dev/voice_svc")) {
          enableAdbRoot(getDevice());
          AdbUtils.runPocNoOutput("CVE-2017-0606", getDevice(), 60);
        }
    }

   /**
     *  b/34389303
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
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
     * CVE-2016-5868
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2016_5868() throws Exception {
        enableAdbRoot(getDevice());
        String enable_USBtethering = "service call connectivity 33 i32 1 s16 text";
        getDevice().executeShellCommand(enable_USBtethering);
        assertFalse(containsDriver(getDevice(), "/sys/kernel/debug/rndis_ipa/loopback_enable"));
    }

    /**
     * b/72459929
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2016_10294() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-10294", getDevice(), 350);
    }

    /**
     * CVE-2017-0609
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2017_0609() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/snd/pcmC0D*")) {
            AdbUtils.runPocNoOutput("CVE-2017-0609", getDevice(), 60);
         }
    }

    /**
     * CVE-2017-0608
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2017_0608() throws Exception {
        /*
         * Non StageFright test.
         */
        if (containsDriver(getDevice(), "/dev/snd/controlC0")) {
            AdbUtils.pushResource("/cve_2017_0608.wav", "/sdcard/cve_2017_0608.wav", getDevice());
            enableAdbRoot(getDevice());
            AdbUtils.runPocNoOutput("CVE-2017-0608", getDevice(), 60);
            getDevice().executeShellCommand("input keyevent KEYCODE_WAKEUP");
            getDevice().disableKeyguard();
            AdbUtils.runCommandLine("am start -a android.intent.action.VIEW -t audio/wav -d "
                + "file:///sdcard/cve_2017_0608.wav",getDevice());
            boolean notAvailable = getDevice().waitForDeviceNotAvailable(120_000);
            if (!notAvailable) {
                AdbUtils.runCommandLine("pkill SIGKILL CVE-2017-0608",getDevice());
                getDevice().nonBlockingReboot();
                updateKernelStartTime();
            }
        }
    }

    /**
     * CVE-2016-5854
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2016_5854() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/sp_kernel")) {
            AdbUtils.runPocNoOutput("CVE-2016-5854", getDevice(), 60);
        }
    }

    /**
     * b/35394329
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2016_5347() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/snd/controlC0")) {
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-5347", getDevice(), 60);
        }
    }

    /**
     * b/35400457
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2017_0613() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/qseecom")) {
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2017-0613", getDevice(),60);
        }
    }

    /**
     * CVE-2016-5855
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2016_5855() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/sp_kernel")) {
            AdbUtils.runCommandLine("dmesg -c", getDevice());
            if (AdbUtils.runPocGetExitStatus("CVE-2016-5855", getDevice(), 60) == 0) {
                String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
                assertMatchesMultiLine(
                        "spcom_handle_lock_ion_buf_command.*?cmd size \\[12\\].*?expected",
                        dmesgOut);
            }
        }
    }

    /**
     *  b/33352393
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    @Test
    public void testPocCVE_2016_10293() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/sys/kernel/debug/mdp/panel_reg")) {
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-10293", getDevice(),60);
        }
    }
}
