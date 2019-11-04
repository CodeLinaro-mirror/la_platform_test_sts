/**
 * Copyright (C) 2016 The Android Open Source Project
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
public class Poc17_01 extends SecurityTestCase {

   /**
     *  b/32219121
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8455() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-8455", getDevice(), 60);
    }

   /**
     *  b/32219255
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8456() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-8456", getDevice(), 60);
        // CTS begins the next test before device finishes rebooting,
        // sleep to allow time for device to reboot.
        Thread.sleep(60000);
    }

   /**
     *  b/32219453
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8457() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-8457", getDevice(), 60);
        // Device takes up to 60 seconds to crash after PoC run.
        Thread.sleep(60000);
    }

    /**
     *  b/32591129
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8475() throws Exception {
        if(containsDriver(getDevice(), "/dev/laser_stmvl53l0")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-8475", getDevice(), 60);
        }
    }

   /**
     *  b/31799972
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8474() throws Exception {
        if(containsDriver(getDevice(), "/dev/stmvl6180_ranging")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-8474", getDevice(), 60);
        }
    }

    /**
     *  b/31795790
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8473() throws Exception {
        if(containsDriver(getDevice(), "/dev/stmvl6180_ranging")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2016-8473", getDevice(), 60);

            // Wait for the result
            Thread.sleep(1000);
            String vulnerableFile = "/persist/calibration/xtalk";
            if (!containsDriver(getDevice(), vulnerableFile)) {
                vulnerableFile = "/vendor/mnt" + vulnerableFile; // b/143855544
            }
            if (containsDriver(getDevice(), vulnerableFile)) {
                String result = AdbUtils.runCommandLine("cat " + vulnerableFile, getDevice());
                assertEquals(result.trim(), "65");
            }
        }
    }

    /**
     *  b/31225246
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8412() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev7")) {
            AdbUtils.runPoc("CVE-2016-8412", getDevice(), 60);
        }
        // STS begins the next test before device finishes rebooting,
        // sleep to allow time for device to reboot.
        Thread.sleep(60000);
    }

    /**
     *  b/32700935
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8435() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/dri/renderD129")) {
            AdbUtils.runPoc("CVE-2016-8435", getDevice(), 60);
        }
    }

    /**
     *  b/31243641
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8444() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev17")) {
            AdbUtils.runPoc("CVE-2016-8444", getDevice(), TIMEOUT_NONDETERMINISTIC);
        }
    }

    /**
     *  b/31791148
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8448() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/graphics/fb0")) {
            AdbUtils.runPoc("CVE-2016-8448", getDevice(), 60);
        }
    }

    /**
     *  b/31798848
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8449() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/tegra_avpchannel")) {
            AdbUtils.runPoc("CVE-2016-8449", getDevice(), 60);
        }
    }

    /**
     *  b/32178033
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8451() throws Exception {
        enableAdbRoot(getDevice());
        String command =
            "echo AAAAAAAAA > /sys/devices/f9924000.i2c/i2c-2/2-0070/power_control";
        AdbUtils.runCommandLine(command, getDevice());
    }

    /**
     *  b/31568617
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_9120() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/ion")) {
            AdbUtils.runPoc("CVE-2016-9120", getDevice(), 60);
        }
    }

    /**
     *  b/32402548
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2017_0403() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2017-0403", getDevice(), 60);
    }

    /**
     *  b/32510733
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2017_0404() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/proc/asound/version")) {
            AdbUtils.runPoc("CVE-2017-0404", getDevice(), 60);
        }
        // STS begins the next test before device finishes rebooting,
        // sleep to allow time for device to reboot.
        Thread.sleep(60000);
    }

    /**
     *  b/72495139
     */
    @RootPermissionTest(minPatchLevel = "2017-01")
    @Test
    public void testPocCVE_2016_8433() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/sec")) {
            AdbUtils.runPoc("CVE-2016-8433", getDevice(), 60);
        }
    }
}
