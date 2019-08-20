/**
 * Copyright (C) 2018 The Android Open Source Project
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
import java.util.concurrent.Callable;
import java.util.regex.Pattern;
import java.util.regex.Matcher;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc16_10 extends SecurityTestCase {

    /**
     *  b/32919560
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3935() throws Exception {
      enableAdbRoot(getDevice());
      if(containsDriver(getDevice(), "/dev/qce")) {
        AdbUtils.runPoc("CVE-2016-3935", getDevice(), 120);
      }
    }

    /**
     *  b/30142668
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2015_8951() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), " /dev/snd/pcmC0D16c")) {
            AdbUtils.runPoc("CVE-2015-8951", getDevice(), 60);
        }
    }

    //High
    /**
     *  b/30874196
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3939() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/graphics/fb0")) {
            AdbUtils.runPoc("CVE-2016-3939", getDevice(), 60);
        }
    }

    /**
     *  b/30204201
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_6673() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/camera.pcl")) {
            AdbUtils.runPoc("CVE-2016-6673", getDevice(), 300);
        }
    }

    /**
     *  b/29953313
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3902() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/wwan_ioctl")) {
            AdbUtils.runPoc("CVE-2016-3902", getDevice(), 60);
        }
    }

    /**
     *  b/30152501
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_6682() throws Exception {
        if(containsDriver(getDevice(), "/dev/msm_aac_in")) {
            enableAdbRoot(getDevice());
            assertFalse(AdbUtils.runPocCheckExitCode("CVE-2016-6682", getDevice(), 30));
        }
    }

    /*
     *  b/30148546
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3910() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("logcat -c" , getDevice());
        AdbUtils.runPoc("CVE-2016-3910", getDevice(), 60);
        String logcat =  AdbUtils.runCommandLine("logcat -d", getDevice());
        assertNotMatchesMultiLine("Fatal signal 11 \\(SIGSEGV\\)" +
                "[\\s\\n\\S]*>>> /system/bin/" +
                "mediaserver <<<", logcat);
    }

    /**
     *  b/29982678
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_6680() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c" , getDevice());
        AdbUtils.runPoc("CVE-2016-6680", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine("Calling CRDA for country", dmesgOut);
    }

    /**
     *  b/29999161
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3901() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/qce")) {
            AdbUtils.runPoc("CVE-2016-3901", getDevice(), 60);
        }
    }

    /**
     *  b/30148243
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_6684() throws Exception {
        String kernelFile = "/sys/kernel/debug/sync";
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), kernelFile)) {
            String cmdLine = String.format("cat %s | grep \"\\[\"", kernelFile);
            String result = AdbUtils.runCommandLine(cmdLine, getDevice());
            String pattern = "\\[([a-fA-F0-9]{8,16})\\]";

            String[] lines = result.split("\n");

            assertNotKernelPointer(new Callable<String>() {
                int index = 0;
                @Override
                public String call() {
                    for (; index < lines.length; index++) {
                        String line = lines[index];
                        // info leak sample :
                        // "[ffffffc012345678] kgsl-syncsource-pid-953-1: active";
                        //  check with pattern "\[[0-9a-fA-F]{8,16}\]"
                        Pattern regexPattern = Pattern.compile(pattern);
                        Matcher regexMatch = regexPattern.matcher(line);
                        if (!regexMatch.find()) {
                           // if line is malformed, skip
                           continue;
                        }
                        return regexMatch.group(1);
                    }
                    return null;
                }
            }, null);
        }
    }

    /**
     *  b/30102557
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3934() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/v4l-subdev12")) {
            AdbUtils.runPoc("CVE-2016-3934", getDevice(), 60);
        }
    }

    /**
     *  b/30152182
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_6681() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/msm_wmapro")) {
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-6681", getDevice(), 60);
        }
    }

    /**
     *  b/29508816
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2015_8955() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c" ,getDevice());
        AdbUtils.runPoc("CVE-2015-8955", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine("CVE-2015-8955 Tainted", dmesgOut);
    }

    /*
     *  b/28760138
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3930() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/mmc0/mmc0:0001/test")) {
            AdbUtils.runPoc("CVE-2016-3930", getDevice(), 300);
        }
    }

    /**
     *  b/30143283
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_6683() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/binder/state")) {
            String sysPath="cat /sys/kernel/debug/binder/state | grep delivered";
            String deliveredMsg = AdbUtils.runCommandLine(sysPath, getDevice());
            String searchPattern = ": ";
            //  each line is seperated by '\n', when vulneralbility is detected,
            //  it will show something like as follows as an exemple:
            //  "  buffer 66190: ffffff8004800100 size 4:0 delivered"
            String[] lines = deliveredMsg.split("\n");
            assertNotKernelPointer(new Callable<String>() {
                int index = 0;
                @Override
                public String call() {
                    for (; index < lines.length; index++) {
                        String line = lines[index];
                        int startIndex = line.indexOf(searchPattern);
                        if (startIndex == -1) {
                            continue;
                        }
                        return line.substring(startIndex + searchPattern.length());
                    }
                    return null;
                }
            }, null);
        }
    }

    //High
    /**
     *  b/30141991
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3940() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/rmi0")) {
            AdbUtils.runPoc("CVE-2016-3940", getDevice(), 60);
        }
    }

    /*
     *  b/30537088
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_6672() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(),
              "/sys/devices/soc.0/f9924000.i2c/i2c-2/2-0020/input/input0/rmidev")) {
            AdbUtils.runPoc("CVE-2016-6672", getDevice(), 60);
        }
    }

    /**
     *  b/29323142
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3860() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("logcat -c", getDevice());
        AdbUtils.runPoc("CVE-2016-3860", getDevice(), 60);
        String logcat = AdbUtils.runCommandLine("logcat -d", getDevice());
        assertNotMatchesMultiLine("CVE-2016-3860 Kernel Leaks Data", logcat);
    }

    /*
     *  b/29157595
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3931() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/qseecom")) {
            AdbUtils.runPoc("CVE-2016-3931", getDevice(), 60);
        }
    }

    //High
    /**
     *  b/29513227
     */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_3903() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev0")) {
            AdbUtils.runPoc("CVE-2016-3903", getDevice(), 60);
        }
    }

   /**
    *  b/30402628
    */
    @RootPermissionTest(minPatchLevel = "2016-10")
    @Test
    public void testPocCVE_2016_6685() throws Exception {
        safeReboot();
        enableAdbRoot(getDevice());
        // screen has to be unlocked so as for dmesg output
        AdbUtils.runCommandLine("input keyevent 82", getDevice());

        String dmesg = AdbUtils.runCommandLine("dmesg | grep mi2s_snd_s", getDevice());
        String pattern = "msm-dai-q6-mi2s-quat.210 ";
        String[] lines = dmesg.split("\n");

        assertNotKernelPointer(new Callable<String>() {
            int index = 0;
            @Override
            public String call() {
                for (; index < lines.length; index++) {
                    String line = lines[index];
                    int startIndex = line.indexOf(pattern);
                    if (startIndex == -1) {
                        continue;
                    }
                    return line.substring(startIndex + pattern.length());
                }
                return null;
            }
        }, null);
     }
}
