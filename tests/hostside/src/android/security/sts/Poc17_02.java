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
import java.util.concurrent.TimeUnit;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc17_02 extends SecurityTestCase {
   /**
     *  b/32450647
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0439() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2017-0439", getDevice(), 60);
    }
    /**
     *  b/31906415
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2016_8481() throws Exception {
        if(containsDriver(getDevice(), "/dev/usf1")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2016-8481", getDevice(), 60);
            TimeUnit.SECONDS.sleep(40);
            // CTS begins the next test before device finishes rebooting,
            // sleep to allow time for device to reboot
        }
    }
    /**
     *  b/32624661
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0436() throws Exception {
        if(containsDriver(getDevice(), "/dev/usf1")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2017-0436", getDevice(), 60);
        }
    }
    /**
     *  b/32769717
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0445() throws Exception {
        if(containsDriver(getDevice(), "/dev/touch_fwu")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2017-0445", getDevice(), 60);
        }
    }
    /**
     *  b/32402310
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0437() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2017-0437", getDevice(), 60);
    }
   /**
     *  b/32402604
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0438() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2017-0438", getDevice(), 60);
    }
   /**
     *  b/32872662
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0441() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2017-0441", getDevice(), 60);
    }
   /**
     *  b/32879283
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2016_8476() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-8476", getDevice(), 60);
    }
   /**
     *  b/32451171
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2016_8420() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-8420", getDevice(), 60);
        //Device restarts up to 50s after POC finishes running
        TimeUnit.SECONDS.sleep(50);
    }
    /**
     *  b/32919560
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0447() throws Exception {
      enableAdbRoot(getDevice());
      if(containsDriver(getDevice(), "/dev/touch_fwu")) {
        AdbUtils.runPoc("CVE-2017-0447", getDevice(), 60);
        //Device restarts up to 50s after PoC finishes running
        TimeUnit.SECONDS.sleep(50);
      }
    }

    /**
     *  b/31707079
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0449() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2017-0449", getDevice(), 60);
    }

    /**
     *  b/32871330
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0442() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c" , getDevice());
        AdbUtils.runPoc("CVE-2017-0442", getDevice(), 60);
        Thread.sleep(1);
        String dmesg = AdbUtils.runCommandLine("dmesg",getDevice());
        assertNotMatches("[\\s\\n\\S]*Tainted[\\s\\n\\S]*", dmesg);
    }

   /**
    *  b/32454494
    */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2016_8419() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-8419", getDevice(), 60);
    }

   /**
     *  b/32636619
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0429() throws Exception {
        if(containsDriver(getDevice(), "/dev/nvhost-as-gpu")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2017-0429", getDevice(), 60);
        }
    }

   /**
     *  b/32917445
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocCVE_2017_0446() throws Exception {
        if(containsDriver(getDevice(), "/dev/touch_fwu")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2017-0446", getDevice(), 60);
        }
    }
}
