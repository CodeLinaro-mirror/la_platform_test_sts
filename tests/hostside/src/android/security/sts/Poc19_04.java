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

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc19_04 extends SecurityTestCase {

    /**
     * b/129357521
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11869() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.enableWifi(getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11869", getDevice(), 60);
    }

    /**
     * b/129359064
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11925() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.enableWifi(getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11925", getDevice(), 60);
    }

    /**
     * CVE-2018-11878
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11878() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.assertWifiConnected(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11878", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine("failed to wait on bcnMissRateComp"
                          +".*?getBcnMissRateCB.*?invalid context magic", dmesgOut);
    }

    /**
     * CVE-2018-11889
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11889() throws Exception {
        enableAdbRoot(getDevice());
        if (AdbUtils.isQualcomm(getDevice())) {
            AdbUtils.assertWifiConnected(getDevice());
            AdbUtils.runCommandLine("dmesg -c", getDevice());
            AdbUtils.runPocNoOutput("CVE-2018-11889", getDevice(), 60);
            String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
            assertNotMatchesMultiLine(
                 "CVE-2018-11889.*?SME timed out while retrieving peer info", dmesgOut);
        }
    }

    /**
     * CVE-2018-11904-5
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_5() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.enableWifi(getDevice());
        if (containsDriver(getDevice(), "/sys/kernel/debug/wlan_wcnss/power_stats")) {
                AdbUtils.runPocNoOutput("CVE-2017-11904-5", getDevice(), 60);
        }
    }

    /**
     * CVE-2018-11904-6
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_6() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-6", getDevice(), 60);
    }

    /**
     * b/111127854
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_9() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.enableWifi(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-9", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine(
                "CVE-2018-11904.*?SME timed out while requesting full power", dmesgOut);
    }

    /**
     * b/111127063
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_10() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.assertWifiConnected(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-10", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine(
                "CVE-2018-11904.*?SME timed out while retrieving Class A statistics", dmesgOut);
    }

    /**
     * CVE-2018-11904-11
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_11() throws Exception {
        getOomCatcher().setHighMemoryTest();
        enableAdbRoot(getDevice());
        getDevice().executeShellCommand("input keyevent KEYCODE_WAKEUP");
        getDevice().disableKeyguard();
        AdbUtils.runCommandLine("am start com.android.cts.hotspot/.MainActivity", getDevice());
        Thread.sleep(1);

        AdbUtils.runCommandLine("am broadcast -a com.android.cts.hotspot.TEST_ACTION "
                                + "-p com.android.cts.hotspot --es HOTSPOT turnOn",getDevice());

        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-11", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());

        getDevice().executeShellCommand("input keyevent KEYCODE_WAKEUP");
        getDevice().disableKeyguard();
        AdbUtils.runCommandLine("am start com.android.cts.hotspot/.MainActivity", getDevice());
        Thread.sleep(1);

        AdbUtils.runCommandLine("am broadcast -a com.android.cts.hotspot.TEST_ACTION "
                                + "-p com.android.cts.hotspot --es HOTSPOT turnOff",getDevice());

        assertNotMatchesMultiLine(
                "CVE-2018-11904.*?SME timed out while retrieving rssi", dmesgOut);
    }

    /**
     * CVE-2018-11904-13
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_13() throws Exception {
        getOomCatcher().setHighMemoryTest();
        enableAdbRoot(getDevice());
        AdbUtils.enableWifi(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-13", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine(
                "CVE-2018-11904.*?SME timed out while requesting full power"
                +".*?iwpriv Full Power completed", dmesgOut);
    }

    /**
     * CVE-2018-11904-14
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_14() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.assertWifiConnected(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-14", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine("wlan_hdd_get_roam_rssi.*?SME timeout while retrieving RSSI",
                                dmesgOut);
    }

    /**
     * CVE-2018-11904-15
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_15() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.assertWifiConnected(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-15", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine(
                "wlan_hdd_set_filter.*?failure waiting for pkt_filter_comp_var", dmesgOut);
    }

    /**
     * CVE-2018-11904-16
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_16() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.assertWifiConnected(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-16", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine(
                "CVE-2018-11904.*?SME timed out while disabling power save", dmesgOut);
    }

    /**
     * CVE-2018-11904-17
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_17() throws Exception {
        getOomCatcher().setHighMemoryTest();
        enableAdbRoot(getDevice());
        getDevice().executeShellCommand("input keyevent KEYCODE_WAKEUP");
        getDevice().disableKeyguard();
        AdbUtils.runCommandLine("am start com.android.cts.hotspot/.MainActivity", getDevice());
        Thread.sleep(1);
        AdbUtils.runCommandLine("am broadcast -a com.android.cts.hotspot.TEST_ACTION "
            +"-p com.android.cts.hotspot --es HOTSPOT turnOn",getDevice());

        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-17", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());

        getDevice().executeShellCommand("input keyevent KEYCODE_WAKEUP");
        getDevice().disableKeyguard();
        AdbUtils.runCommandLine("am start com.android.cts.hotspot/.MainActivity", getDevice());
        Thread.sleep(1);
        AdbUtils.runCommandLine("am broadcast -a com.android.cts.hotspot.TEST_ACTION "
            +"-p com.android.cts.hotspot --es HOTSPOT turnOff",getDevice());

        assertNotMatchesMultiLine(
                "CVE-2018-11904.*?SME timed out while retrieving txrx_rate", dmesgOut);
    }

    /**
     * CVE-2018-11904-18
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_18() throws Exception {
        enableAdbRoot(getDevice());
        if (AdbUtils.isQualcomm(getDevice())) {
            AdbUtils.enableWifi(getDevice());
            AdbUtils.runCommandLine("dmesg -c", getDevice());
            AdbUtils.runPocNoOutput("CVE-2018-11904-18", getDevice(), 60);
            String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
            assertNotMatchesMultiLine(
                 "CVE-2018-11904.*?Setting FW MEM DUMP LOGGER event.*?fw_mem_dump_req timeout",
                 dmesgOut);
       }
    }

    /**
     * CVE-2018-11904-19
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_19() throws Exception {
        enableAdbRoot(getDevice());
        if (AdbUtils.isQualcomm(getDevice())) {
            AdbUtils.assertWifiConnected(getDevice());
            AdbUtils.runCommandLine("dmesg -c", getDevice());
            AdbUtils.runPocNoOutput("CVE-2018-11904-19", getDevice(), 60);
            String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
            assertNotMatchesMultiLine(
                 "CVE-2018-11904-19.*?SME timed out while retrieving link status", dmesgOut);
        }
    }

    /**
     * CVE-2018-11904-20
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_20() throws Exception {
        enableAdbRoot(getDevice());
        if (AdbUtils.isQualcomm(getDevice())) {
            AdbUtils.assertWifiConnected(getDevice());
            AdbUtils.runCommandLine("dmesg -c", getDevice());
            AdbUtils.runPocNoOutput("CVE-2018-11904-20", getDevice(), 60);
            String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
            assertNotMatchesMultiLine(
                 "CVE-2018-11904-.*?SME timed out while retrieving statistics", dmesgOut);
        }
    }

    /**
     * CVE-2018-11904-21
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_21() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.enableWifi(getDevice());
        AdbUtils.assertWifiConnected(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-21", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine(".*?SME timed out while setting random mac.*?", dmesgOut);
    }

    /**
     * CVE-2018-11904-22
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_22() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.enableWifi(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2017-11904-22", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine("wma_dcc_get_stats.*?Invalid parameter", dmesgOut);
    }
}
