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
import java.util.concurrent.Callable;

@RootPermissionTest
public class Poc16_12 extends SecurityTestCase {

    //Highs
    /*
     *  b/28799389
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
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
    public void testPocCVE_2015_7872() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2015-7872", getDevice(), 60);
    }

    /**
     *  b/31095224
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    public void testPocCVE_2016_6787() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-6787", getDevice(), 60);
    }

  /**
  * b/31494725
  */
  @RootPermissionTest(minPatchLevel = "2016-12")
  public void testPocCVE_2016_8401() throws Exception {
    enableAdbRoot(getDevice());
    if(containsDriver(getDevice(), "/sys/kernel/debug/ion/clients/qseecom-kernel-0")){
      String out = AdbUtils.runPoc("CVE-2016-8401", getDevice());
      assertNotMatchesMultiLine("qsecom:[\\s\\n]*[0-9a-fA-F]+ :[\\s\\n]*[0-9a-fA-F]+" +
                       " : [a-f0-9A-F]{7,15}[^0]", out);
    }
  }

    /**
     *  b/31496950
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    public void testPocCVE_2016_8404() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/ghsic_ctrl_xport/status")) {
            String out = AdbUtils.runPoc("CVE-2016-8404", getDevice(), 60);
            assertNotMatchesMultiLine("INFO_LEAK=#PORT:*[0-9]+[\\s\\n]*port:" +
                             "[\\s\\n]*[0-9a-fA-F]+", out);
        }
    }

    /**
     *  b/31495348
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    public void testPocCVE_2016_8403() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/ghsic_data_xport/status")) {
            String out = AdbUtils.runPoc("CVE-2016-8403", getDevice(), 60);
            assertNotMatchesMultiLine("INFO_LEAK=#PORT:*[0-9]+[\\s\\n]*port#:" +
                             "[\\s\\n]*[0-9a-fA-F]+", out);
        }
    }

    /*
     *  b/31910462
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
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
    public void testPocCVE_2016_6756() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-6756", getDevice(), 60);
    }

   /**
     *  b/31252384
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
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
    public void testPocCVE_2016_6755() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev8")) {
            AdbUtils.runPocNoOutput("CVE-2016-6755", getDevice(), 300);
        }
    }

    /**
     *  b/31746399
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    public void testPocCVE_2014_9910() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2014-9910", getDevice(), 60);
    }

    /**
     *  b/31676542
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    public void testPocCVE_2014_9909() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2014-9909", getDevice(), 60);
    }

    /**
     *  b/31495687
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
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
    public void testPocCVE_2016_8407() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/android_mbim")) {
            AdbUtils.runCommandLine("dmesg -c" , getDevice());
            AdbUtils.runPoc("CVE-2016-8407", getDevice(), 60);
            String result = AdbUtils.runCommandLine("dmesg" , getDevice());
            assertNotMatchesMultiLine("dev (?!0{16})[a-zA-Z0-9]{16} "+
                             "req [\\s]* \\(null\\) req->buf [\\s]*\\"+
                             "(null\\)",result);
        }
    }

    /**
     *  b/31496571
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    public void testPocCVE_2016_8408() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/nvmap/iovmm/allocations")){
            String output = AdbUtils.runPoc("CVE-2016-8408", getDevice(), 60);
            assertNotMatchesMultiLine("Match file=/sys/kernel/debug/nvmap/"+
                                      "iovmm/allocations.*buf=.*[a-fA-F0-9]{16}",
                                       output);
        }
    }

    /*
     * b/31495231
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    public void testPocCVE_2016_8402() throws Exception {
        enableAdbRoot(getDevice());
        assertFalse(AdbUtils.runPocCheckExitCode("CVE-2016-8402", getDevice(), 60));
    }

    /**
     *  b/31253255
     */
    @RootPermissionTest(minPatchLevel = "2016-12")
    public void testPocCVE_2016_8391() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/msm_aac") && containsDriver(getDevice(), "/dev/ion")) {
            // device reboots due to kernel panic in vulnerable build
            AdbUtils.runPocNoOutput("CVE-2016-8391", getDevice(), 300);
        }
    }
}
