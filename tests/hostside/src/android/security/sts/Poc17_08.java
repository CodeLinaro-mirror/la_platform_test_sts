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
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

import java.util.Scanner;
import java.util.concurrent.Callable;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc17_08 extends SecurityTestCase {

    /**
     *  b/35258962
     */
    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocCVE_2017_9678() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/graphics/fb0")) {
            AdbUtils.runPoc("CVE-2017-9678", getDevice(), 60);
        }
    }

    /**
     *  b/35764241
     */
    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocCVE_2017_9680() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/qbt1000")) {
            AdbUtils.runPocNoOutput("CVE-2017-9680", getDevice(), 120);
        }
    }

    /**
     *  b/36266767
     */
    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocCVE_2017_10661() throws Exception {
        getOomCatcher().setHighMemoryTest();
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("Bug-36266767", getDevice(), TIMEOUT_NONDETERMINISTIC);
    }

    /**
     *  b/36591162
     */
    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocCVE_2017_0751() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/qce")) {
            AdbUtils.runPoc("Bug-36591162", getDevice(), 60);
        }
    }

    /**
     *  b/35764875
     */
    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocCVE_2017_0748() throws Exception {
      enableAdbRoot(getDevice());
      if(containsDriver(getDevice(), "/dev/msm_aac")) {
            String pocOut = AdbUtils.runPoc("Bug-35764875", getDevice(), 60);
            assertNotMatchesMultiLine("information leaked, trycount=[0-9]" +
                             "+, rc=-[0-9]+, event_type=[0-9]+[\\s][0-9]{80}", pocOut);
      }
    }

    /**
     *  b/35644510
     */
    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocCVE_2017_9679() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/qbt1000")) {
            String pocOut = AdbUtils.runPoc("Bug-35644510", getDevice(), 60);
            // info leak sample:
            // "[+] Opened qbtp1000 device"
            // "KERNEL ADDRESS LEAKED = 0xffffffc0f364fe90"
            String[] lines = pocOut.split("\n");
            String pattern = "KERNEL ADDRESS LEAKED = 0x";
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
     *  b/36818198
     *
     *  This test relies upon the existence of the following hddLog call in the function
     *  "__wlan_hdd_cfg80211_extscan_set_bssid_hotlist" in
     *  drivers/staging/qcacld-2.0/CORE/HDD/src/wlan_hdd_cfg80211.c:
     *  "hddLog(VOS_TRACE_LEVEL_ERROR, FL("attr mac address failed"));"
     */
    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocCVE_2017_9694() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPoc("Bug-36818198", getDevice(), 60);
        String pocOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine("wlan: \\[[0-9]+:E :HDD\\] " +
                         "__wlan_hdd_cfg80211_extscan_set_bssid_hotlist: " +
                         "2775: attr mac address failed", pocOut);
    }

    /**
     * b/32524214
     */
    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocCVE_2017_0747() throws Exception {
        enableAdbRoot(getDevice());
        Scanner ps = new Scanner(
            // Android O and newer require -A, N and older don't understand it
            AdbUtils.runCommandLine("( ps -A || ps ) | grep qseecomd", getDevice()));
        while(ps.hasNext()){
            ps.next();
            int pid = ps.nextInt();
            Scanner capEff = new Scanner(AdbUtils.runCommandLine(
                "cat /proc/"+pid+"/status | grep CapEff", getDevice()));
            ps.nextLine();
            capEff.next();
            long capabilities = capEff.nextLong(16);
            assertTrue(0 == (capabilities & (1 << 21)));
        }
    }
}
