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
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc17_07 extends SecurityTestCase {

    /**
     *  b/34126808
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_8263() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/ashmem")) {
            AdbUtils.runPoc("CVE-2017-8263", getDevice(), 60);
        }
    }
    /**
     *  b/33863407
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_8266() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/mdp/reg")) {
            AdbUtils.runPoc("Bug-33863407", getDevice(), 60);
        }
    }

    /**
     *  b/34973477
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_0705() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/proc/net/psched")) {
            AdbUtils.runPoc("CVE-2017-0705", getDevice(), 60);
        }
    }

    /**
     * b/34173755
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_8267() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/ashmem")) {
           AdbUtils.runPoc("Bug-34173755", getDevice(), TIMEOUT_NONDETERMINISTIC);
        }
    }

     /**
     *  b/35950388
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_8271() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/mdss_rotator")) {
          AdbUtils.runPocNoOutput("Bug-35950388", getDevice(), 60);
        }
    }

    /**
     *  b/34624155
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_8260() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev*")) {
           AdbUtils.runPocNoOutput("Bug-34624155", getDevice(), 60);
        }
    }

    /**
     *  b/33299365
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_8264() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev*")) {
           AdbUtils.runPocNoOutput("Bug-33299365", getDevice(), 60);
        }
    }

    /**
     *  b/35950805
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_8272() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/graphics/fb2")) {
          AdbUtils.runPocNoOutput("Bug-35950805", getDevice(), 60);
        }
    }

    /**
     *  b/35468048
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_0709() throws Exception {
        enableAdbRoot(getDevice());
        String pocOut = AdbUtils.runPoc("Bug-35468048", getDevice(), 60);
        assertNotMatchesMultiLine("read succeeded: [0-9]+ bytes[\\s][\\S]" +
                         "{3} content: 0x[0-9]+. 0x[0-9]+", pocOut);
    }

   /**
     *  b/72325758
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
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
     *  b/34951864
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_0710() throws Exception {
        enableAdbRoot(getDevice());
        assertFalse("VULNERABLE EXIT CODE FOUND",
                    AdbUtils.runPocCheckExitCode("CVE-2017-0710", getDevice(), 60));
    }

    /**
     *  b/35805460
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_5970() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocNoOutput("CVE-2017-5970", getDevice(), 90);
    }

    /*
     *  b/32341313
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_8265() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/video33")) {
          AdbUtils.runPocNoOutput("CVE-2017-8265", getDevice(), TIMEOUT_NONDETERMINISTIC);
        }
    }

    /**
     * b/36385715
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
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

    /**
     * b/72386819
     */
    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocCVE_2017_8257() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2017-8257", getDevice(), 360);
    }
 }
