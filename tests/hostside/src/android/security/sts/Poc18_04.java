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

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc18_04 extends SecurityTestCase {

    /**
     * b/33967002
     */
    @RootPermissionTest(minPatchLevel = "2018-04")
    @Test
    public void testPocCVE_2017_8269() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPoc("CVE-2017-8269", getDevice());
        String out = AdbUtils.runCommandLine("dmesg", getDevice());
        String vuln_log = "ipa-wan ipa_wwan_ioctl.*AccessOutofRange";
        assertNotMatchesMultiLine(vuln_log, out);
    }

    /**
     * CVE-2017-11011
     */
    @RootPermissionTest(minPatchLevel = "2018-04")
    @Test
    public void testPocCVE_2017_11011() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("logcat -c", getDevice());
        if (containsDriver(getDevice(), "/dev/spcom") &&
                containsDriver(getDevice(), "/dev/sp_kernel")) {
            if (AdbUtils.runPocGetExitStatus("CVE-2017-11011", getDevice(), 60) == 0) {
                Thread.sleep(3000);
                String logcat = AdbUtils.runCommandLine("logcat -d", getDevice());
                assertMatchesMultiLine(
                "spcom_unregister_client\\(\\) \\[tp\\]id \\[.*\\] done", logcat);
            }
        }
    }

    /**
     * CVE-2017-13306
     */
    @RootPermissionTest(minPatchLevel = "2018-04")
    @Test
    public void testPocCVE_2017_13306() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("logcat -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2017-13306", getDevice(), 60);
    }
}
