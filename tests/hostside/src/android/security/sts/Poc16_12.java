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
import java.util.concurrent.Callable;

import java.util.concurrent.Callable;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc16_12 extends SecurityTestCase {

    //Highs
    /*
     *  b/28799389
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_3865() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/rmi0")) {
            AdbUtils.runPoc("CVE-2016-3865", getDevice(), 60);
        }
    }

    /**
     *  b/31253168
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2015_7872() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2015-7872", getDevice(), 60);
    }

    /**
     *  b/31095224
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_6787() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-6787", getDevice(), 60);
    }

  /**
  * b/31494725
  */
  @RootPermissionTest(minPatchLevel = "2016-12")
  @Test
  public void testPocCVE_2016_8401() throws Exception {
    enableAdbRoot(getDevice());
    if(containsDriver(getDevice(), "/sys/kernel/debug/ion/clients/qseecom-kernel-0")){
      String out = AdbUtils.runPoc("CVE-2016-8401", getDevice());
      // info leak sample :
      // "qsecom:             1000 :                1 : ffffffc09b6e3b00"
      String[] lines = out.split("\n");
      assertNotKernelPointer(new Callable<String>() {
        int index = 1;  //  offset by to ignore info header
        @Override
        public String call() {
          for (; index < lines.length; index++) {
            String line = lines[index];
            if (!line.contains("qsecom:")) {
              continue;
            }

            String[] fields = line.split(":");
            return fields[fields.length - 1].trim();
          }
          return null;
        }
      }, null);
    }
  }

    /**
     *  b/31496950
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_8404() throws Exception {
        String kernelFile = "/sys/kernel/debug/ghsic_ctrl_xport/status";
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), kernelFile)) {
            String out = AdbUtils.runPoc("CVE-2016-8404", getDevice(), 60);
            // info leak sample :
            // "Match file=/sys/kernel/debug/ghsic_ctrl_xport/status, buf=#PORT:0 port: ffffffc066892400"
            String[] lines = out.split("\n");
            String pattern = "port:";
            assertNotKernelPointer(new Callable<String>() {
                int index = 0;
                @Override
                public String call() {
                    for (; index < lines.length; index++) {
                        String line = lines[index];
                        if (!line.contains(kernelFile)) {
                            continue;
                        }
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
     *  b/31495348
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_8403() throws Exception {
        String kernelFile = "/sys/kernel/debug/ghsic_data_xport/status";
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), kernelFile)) {
            String out = AdbUtils.runPoc("CVE-2016-8403", getDevice(), 60);
            // info leak sample :
            // "Match file=/sys/kernel/debug/ghsic_data_xport/status, buf=#PORT:0 port#:   ffffffc0668c9800"
            String[] lines = out.split("\n");
            String pattern = "port#:";
            assertNotKernelPointer(new Callable<String>() {
                int index = 0;
                @Override
                public String call() {
                    for (; index < lines.length; index++) {
                        String line = lines[index];
                        if (!line.contains(kernelFile)) {
                            continue;
                        }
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

    /*
     *  b/31910462
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_6777() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/nvhost-gpu")) {
            AdbUtils.runPocNoOutput("CVE-2016-6777", getDevice(), 60);
        }
    }

    /*
     *  b/29464815
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_6756() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-6756", getDevice(), 60);
    }

   /**
     *  b/31252384
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_6791() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c" ,getDevice());
        AdbUtils.runCommandLine("setenforce 0",getDevice());
        if(containsDriver(getDevice(), "/dev/msm_multi_aac") &&
           containsDriver(getDevice(), "/dev/ion")) {
            AdbUtils.runPoc("CVE-2016-6791", getDevice(), 60);
            String dmesgOut = AdbUtils.runCommandLine("cat /sys/fs/pstore/console-ramoops",
                              getDevice());
            assertNotMatchesMultiLine("CVE-2016-6791 Tainted" + "[\\s\\n\\S]*" +
                             "Fatal exception", dmesgOut);
        }
    }

    /*
     *  b/30740545
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_6755() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev8")) {
            AdbUtils.runPocNoOutput("CVE-2016-6755", getDevice(), TIMEOUT_NONDETERMINISTIC);
        }
    }

    /**
     *  b/31746399
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2014_9910() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2014-9910", getDevice(), 60);
    }

    /**
     *  b/31676542
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2014_9909() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2014-9909", getDevice(), 60);
    }

    /**
     *  b/31495687
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_8409() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/nvmap/iovmm/maps")) {
            assertFalse("VULNERABLE EXIT CODE FOUND",
                    AdbUtils.runPocCheckExitCode("CVE-2016-8409", getDevice(), 60));
        }
    }

    /**
     *  b/30148242
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_6757() throws Exception {
        String sysKernelMdpBufferString = "/sys/kernel/debug/mdp/buffers";
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), sysKernelMdpBufferString)) {
            String cmdLine = String.format("cat %s", sysKernelMdpBufferString);
            String result = AdbUtils.runCommandLine(cmdLine, getDevice());
            // info leak sample :
            // "pnum=9 state=ACTIVE  addr=0x0000000002140000 size=15921152 ihdl=0xffffffc0875a39c0 alloc_time=1336.179392202"
            // "pnum=9 state=CLEANUP addr=0x0000000002140000 size=15921152 ihdl=0xffffffc0875a39c0 alloc_time=1336.162770223"
            String[] lines = result.split("\n");
            String pattern = "ihdl=0x";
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
     *  b/31802656
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_8407() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/android_mbim")) {
            AdbUtils.runCommandLine("dmesg -c" , getDevice());
            AdbUtils.runPoc("CVE-2016-8407", getDevice(), 60);
            String result = AdbUtils.runCommandLine("dmesg" , getDevice());
            // info leak sample :
            // "[ 5374.132318] mbim_write: mbim_write: dev ffffffc06c7cca00 req (null) req->buf (null)"
            String[] lines = result.split("\n");
            String pattern = "mbim_write: dev";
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
     *  b/31496571
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_8408() throws Exception {
        String kernelFile= "/sys/kernel/debug/nvmap/iovmm/allocations";
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), kernelFile)){
            String output = AdbUtils.runPoc("CVE-2016-8408", getDevice(), 60);
            // info leak sample :
            // "Match file=/sys/kernel/debug/nvmap/iovmm/allocations, " +
            // "buf=                                             0        128K 3d000001      3      1      0      1 ffffffc007eae800"
            String[] lines = output.split("\n");
            assertNotKernelPointer(new Callable<String>() {
                int index = 0;  //  offset by to ignore info header
                @Override
                public String call() {
                    for (; index < lines.length; index++) {
                        String line = lines[index];
                        if (!line.contains(kernelFile)) {
                            continue;
                        }

                        String[] fields = line.split("\\s+");
                        return fields[fields.length - 1].trim();
                    }
                    return null;
                }
            }, null);
        }
    }

    /*
     * b/31495231
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_8402() throws Exception {
        enableAdbRoot(getDevice());
        String out = AdbUtils.runPoc("CVE-2016-8402", getDevice());
        // info leak sample :
        // "Match file=/sys/kernel//debug/binder/proc//1053, buf=  buffer 1340419: ffffff8007500050 size 4:0 delivered"
        String[] lines = out.split("\n");
        assertNotKernelPointer(new Callable<String>() {
          int index = 1;  //  offset by to ignore info header
          @Override
          public String call() {
            for (; index < lines.length; index++) {
              String line = lines[index];
              if (!line.contains("/sys/kernel//debug/binder/proc")) {
                continue;
              }

              String[] fields = line.split(":");
              return fields[1].trim();
            }
            return null;
          }
        }, null);
    }

    /**
     *  b/31253255
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_8391() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/msm_aac") && containsDriver(getDevice(), "/dev/ion")) {
            // device reboots due to kernel panic in vulnerable build
            AdbUtils.runPoc("CVE-2016-8391", getDevice(), 300);
        }
    }

    /*
     *  b/30955111
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    @Test
    public void testPocCVE_2016_6786() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-6786", getDevice(), 60);
    }
}
