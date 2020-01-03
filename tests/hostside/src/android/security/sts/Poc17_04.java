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
import com.android.tradefed.log.LogUtil.CLog;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

import java.util.concurrent.Callable;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc17_04 extends SecurityTestCase {

    /**
     *  b/33544431
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2017_0576() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/qce")) {
            AdbUtils.runPoc("CVE-2017-0576", getDevice(), 60);
        }
    }

    /**
     *  b/34325986
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2017_0580() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/touch_fwu")) {
            AdbUtils.runPoc("CVE-2017-0580", getDevice(), 60);
        }
    }

    /**
     *  b/33353601
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2017_0462() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/seemplog")) {
            AdbUtils.runPoc("CVE-2017-0462", getDevice(), 60);
       }
    }

    /**
     *  b/33842951
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2017_0577() throws Exception {
      enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/touch_fwu")) {
            AdbUtils.runPoc("CVE-2017-0577", getDevice(), 60);
        }
    }

    /**
     *  b/33966912
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2016_10231() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/snd/controlC0")) {
            AdbUtils.runPoc("CVE-2016-10231", getDevice(), 60);
        }
    }

    /**
     *  b/33649808
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2017_0586() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/snd/controlC0")) {
            AdbUtils.runPoc("CVE-2017-0586", getDevice(), 60);
        }
    }

    /**
     *  b/32551280
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2016_5346() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/msm_subsys/adsp")) {
            String pocOut = AdbUtils.runPoc("Bug-32551280", getDevice(), 60);
            // info leak sample:
            // "[+] get 64 bits kernel stack information: 0xffffffc0b3927e70"
            String[] lines = pocOut.split("\n");
            String pattern = "get 64 bits kernel stack information: 0x";
            assertNotKernelPointer(new Callable<String>() {
                int index = 0;
                @Override
                public String call() {
                    for (; index < lines.length; index++) {
                        String line = lines[index];
                        int index = line.indexOf(pattern);
                        if (index == -1) {
                            continue;
                        }
                        return line.substring(index + pattern.length());
                    }
                    return null;
                }
            }, null);
        }
    }

    /**
     * b/32591350
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCve_2017_0545() throws Exception {
        enableAdbRoot(getDevice());
        try (AutoCloseable mallocDebug =
                AdbUtils.withLibcMallocDebug("audioserver", "backtrace guard", getDevice())) {
            if (mallocDebug == null) {
                CLog.e("Could not restart the audio server!");
            } else {
                AdbUtils.runCommandLine("logcat -c" , getDevice());
                AdbUtils.runPocNoOutput("CVE-2017-0545", getDevice(), 60);
                String logcatOut = AdbUtils.runCommandLine("logcat -d", getDevice());
                assertNotMatchesMultiLine("HAS A CORRUPTED REAR GUARD", logcatOut);
            }
        }
     }

     /**
       *  b/32831370
       */
      @RootPermissionTest(minPatchLevel = "2017-04")
      @Test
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
    @Test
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
     *  b/32761463
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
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
    @Test
    public void testPocCVE_2017_0584() throws Exception {
      enableAdbRoot(getDevice());
      if(containsDriver(getDevice(), "/proc/cld/athdiagpfs")){
        String out = AdbUtils.runPoc("CVE-2017-0584", getDevice());
        assertNotMatchesMultiLine("INFO LEAK DETECTED", out);
      }
    }

    /**
     *  b/34390017
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2016_10234() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/ipa")) {
            AdbUtils.runPocNoOutput("CVE-2016-10234", getDevice(), 60);
        }
    }

    /**
     *  b/33040280
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2017_0325() throws Exception {
      enableAdbRoot(getDevice());
      if(containsDriver(getDevice(), "/dev/hidraw0")) {
        AdbUtils.runPoc("CVE-2017-0325", getDevice(), 60);
      }
    }

    /**
     *  b/32068683
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2017_0583() throws Exception {
      enableAdbRoot(getDevice());
      AdbUtils.runCommandLine("logcat -c", getDevice());
      AdbUtils.runPoc("CVE-2017-0583", getDevice(), 60);
      String logcatOut = AdbUtils.runCommandLine("logcat -d", getDevice());
      assertMatchesMultiLine("Disabled CONFIG_CP_ACCESS in kernelconfig", logcatOut);
    }

    /**
     * b/32475556
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2017_0585() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/system/lib64/libwifi-service.so") ||
                containsDriver(getDevice(), "/system/lib/libwifi-service.so")) {
            AdbUtils.runCommandLine("logcat -c", getDevice());
            AdbUtils.runPoc("CVE-2017-0585", getDevice(), 60);
            String logcatOut = AdbUtils.runCommandLine("logcat -d", getDevice());
            assertNotMatchesMultiLine("SSID AAAAAAAAAAAAAAAAAAAAAAAAA", logcatOut);
        }
    }

    /**
     * b/72461894
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2017_6425() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/graphics/fb0")) {
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2017-6425", getDevice(), 60);
        }
    }

    /**
     * CVE-2016-10232
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2016_10232() throws Exception {
        String readCmd = "cat /sys/kernel/debug/mdp/panel_off";
        String setCmd = "echo c 1 /sys/kernel/debug/mdp/panel_off";
        String updateCmd = "echo d -2 /sys/kernel/debug/mdp/panel_off";

        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/sys/kernel/debug/mdp/panel_off")) {
            AdbUtils.runCommandLine(setCmd, getDevice());
            String oldOutput = AdbUtils.runCommandLine(readCmd, getDevice());
            AdbUtils.runCommandLine(updateCmd, getDevice());
            String newOutput = AdbUtils.runCommandLine(readCmd, getDevice());
            assertTrue(newOutput.equals(oldOutput));
        }
    }

    /*
     * CVE-2017-10998
     */
    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocCVE_2017_10998() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/msm_g711alaw")
                && containsDriver(getDevice(), "/dev/ion")) {
            assertNotKernelPointer(() -> {
                AdbUtils.runCommandLine("dmesg -c", getDevice());
                AdbUtils.runPocNoOutput("CVE-2017-10998", getDevice(), 60);
                String dmesgOut = AdbUtils.runCommandLine(
                        "dmesg | grep audio_aio_ion_lookup_vaddr", getDevice());
                String pattern = "multiple hits for vaddr ";
                int index = dmesgOut.indexOf(pattern);
                if (index == -1) {
                    return null;
                }
                return dmesgOut.substring(index + pattern.length());
            }, getDevice());
        }
    }
}
