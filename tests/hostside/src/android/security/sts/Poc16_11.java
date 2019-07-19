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
import java.util.concurrent.Callable;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc16_11 extends SecurityTestCase {

   /**
     *  b/30034511
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_6738() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("logcat -c" , getDevice());
        AdbUtils.runPoc("CVE-2016-6738", getDevice(), 60);
        String logcat =  AdbUtils.runCommandLine("logcat -d", getDevice());
        assertNotMatchesMultiLine("CVE-2016-6738 ioctl fail", logcat);
    }

   /**
     *  b/30149174
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_6753() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(),"/sys/fs/cgroup")) {
            String mount_cmd =
            "mount -t cgroup -o debug debug /sys/fs/cgroup";
            AdbUtils.runCommandLine(mount_cmd, getDevice());
            String run_cmd =
            "cat /sys/fs/cgroup/debug.cgroup_css_links";
            String result = AdbUtils.runCommandLine(run_cmd, getDevice());
            //  info leak sample :
            // "css_set ffffffc03d994000"
            String[] lines = result.split("\n");
            String pattern = "css_set";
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
                        return line.substring(index + pattern.length()).trim();
                    }
                    return null;
                }
            }, null);
        }
    }

   /**
     *  b/32636619
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_6745() throws Exception {
        if(containsDriver(getDevice(),
           "/sys/devices/soc.0/f9924000.i2c/i2c-2/2-0070/input/input0/imagesize")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2016-6745", getDevice(), 60);
        }
    }

   /**
     *  b/30799828
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_6742() throws Exception {
        if(containsDriver(getDevice(),
           "/sys/devices/soc.0/f9924000.i2c/i2c-2/2-0020/imagesize")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2016-6742", getDevice(), 60);
        }
    }

    /*
     *  b/30937462
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_6743() throws Exception {
        if(containsDriver(getDevice(),
           "/sys/devices/soc.0/f9924000.i2c/i2c-2/2-0020/imagesize") &&
           containsDriver(getDevice(),
           "/sys/devices/soc.0/f9924000.i2c/i2c-2/2-0020/data") ) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2016-6743", getDevice(), 60);
        }
    }

    /**
     *  b/30311977
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_3904() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-3904", getDevice(), 60);
    }

    /**
     *  b/30312054
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_6750() throws Exception {
        enableAdbRoot(getDevice());
        String driver = "/sys/kernel/debug/smp2p/int_stats";
        // | Processor | Incoming Id | Incoming # | Outgoing # | Base Ptr |   Mask   |
        // | modem (1) |          59 |          8 |          5 | ffffff800083a008 | 00004000 |
        //                                                       ^^^ 11th field split by "| "

        if (containsDriver(getDevice(), driver)) {
            assertNotKernelPointer(() -> {
                enableAdbRoot(getDevice());
                String result = AdbUtils.runCommandLine("cat " + driver , getDevice());
                return result.split("\\| ")[11];
            }, getDevice());
        }
    }

    /**
     *  b/30074605
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_6739() throws Exception {
        if(containsDriver(getDevice(), "/dev/v4l-subdev14")) {
            enableAdbRoot(getDevice());
            AdbUtils.runCommandLine("logcat -c" , getDevice());
            AdbUtils.runPoc("CVE-2016-6739", getDevice(), 60);
            String logcatOut =  AdbUtils.runCommandLine("logcat -d", getDevice());
            assertNotMatchesMultiLine("Fatal signal", logcatOut);
        }
    }

    /**
     *  b/30593266
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_3907() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(),"/dev/msm_wma")){
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-3907", getDevice(), 60);
        }
    }

    /**
     *  b/30445973
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_3906() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(),"/d/msm_core/enable")){
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-3906", getDevice(), 60);
        }
    }

    /**
     *  b/30400942
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_6728() throws Exception {
        if(containsDriver(getDevice(), "/dev/ion")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-6728", getDevice(), 60);
        }
    }

    /**
     *  b/28751152
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2014_9874() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/msm_aac_in")) {
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2014-9874", getDevice(), 60);
        }
    }

    /*
     *  b/31498159
     */
    @RootPermissionTest(minPatchLevel = "2016-11")
    @Test
    public void testPocCVE_2016_6752() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/qseecom")){
            AdbUtils.runCommandLine("dmesg -c" ,getDevice());
            AdbUtils.runPoc("CVE-2016-6752", getDevice(), 60);
            String dmesg = AdbUtils.runCommandLine("dmesg", getDevice());
            assertNotMatchesMultiLine("[aA]{8}", dmesg);
        }
    }
}
