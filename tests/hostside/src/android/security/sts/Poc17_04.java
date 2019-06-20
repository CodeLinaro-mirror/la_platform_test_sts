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

import static org.junit.Assert.*;

@RootPermissionTest
public class Poc17_04 extends SecurityTestCase {

   /**
     *  b/32831370
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    public void testPocCVE_2017_6423_1() throws Exception {
        if(containsDriver(getDevice(), "/sys/kernel/debug/spmi/spmi-0")) {
            enableAdbRoot(getDevice());
            AdbUtils.runCommandLine("echo 0x112233 > /sys/kernel/debug/spmi/spmi-0/address",
                getDevice());
            AdbUtils.runCommandLine("echo 4 > /sys/kernel/debug/spmi/spmi-0/count",
                getDevice());
            AdbUtils.runCommandLine("echo 0x01 0x02 0x03 > /sys/kernel/debug/spmi/spmi-0/data",
                getDevice());
            // CTS begins the next test before device finishes rebooting,
            // sleep to allow time for device to reboot.
            Thread.sleep(60000);
        }
    }

   /**
     *  b/32831370
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    public void testPocCVE_2017_6423_2() throws Exception {
        if(containsDriver(getDevice(), "/sys/kernel/debug/l2_indirect")) {
            enableAdbRoot(getDevice());
            AdbUtils.runCommandLine("echo 0x0 > /sys/kernel/debug/l2_indirect/address",
                getDevice());
            AdbUtils.runCommandLine("cat /sys/kernel/debug/l2_indirect/get",
                getDevice());
            // CTS begins the next test before device finishes rebooting,
            // sleep to allow time for device to reboot.
            Thread.sleep(60000);
        }
    }

    /**
     * b/32761463
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    public void testPocCVE_2014_9922() throws Exception {
      enableAdbRoot(getDevice());
      AdbUtils.runCommandLine(
          "for i in `seq 1024`; do mount -t sdcardfs /data/media /data/media; done",
          getDevice());
      AdbUtils.runCommandLine("mount", getDevice());
      // STS begins the next test before device finishes rebooting,
      // sleep to allow time for device to reboot.
      Thread.sleep(60000);
    }

    /**
     * b/32074353
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    public void testPocCVE_2017_0584() throws Exception {
      enableAdbRoot(getDevice());
      if(containsDriver(getDevice(), "/proc/cld/athdiagpfs")){
        String out = AdbUtils.runPoc("CVE-2017-0584", getDevice());
        assertNotMatchesMultiLine("INFO LEAK DETECTED", out);
      }
    }

    /**
     *  b/33040280
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    public void testPocCVE_2017_0325() throws Exception {
      enableAdbRoot(getDevice());
      if(containsDriver(getDevice(), "/dev/hidraw0")) {
        AdbUtils.runPoc("CVE-2017-0325", getDevice(), 60);
      }
    }

    /**
     * b/32068683
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    public void testPocCVE_2017_0583() throws Exception {
        enableAdbRoot(getDevice());
        assertFalse(containsDriver(getDevice(), "/sys/devices/cpaccess/cpaccess0/cp_rw"));
    }

    /**
     * b/72461894
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    public void testPocCVE_2017_6425() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/graphics/fb0")) {
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2017-6425", getDevice(), 60);
        }
    }
 }
