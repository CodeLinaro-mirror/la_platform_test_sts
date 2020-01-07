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

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc19_05 extends SecurityTestCase {

    /**
     * CVE-2018-13919
     */
    @RootPermissionTest(minPatchLevel = "2019-05")
    @Test
    public void testPocCVE_2018_13919() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/ipa")) {
            AdbUtils.runCommandLine("dmesg -c", getDevice());
            AdbUtils.runPocNoOutput("CVE-2018-13919", getDevice(), 60);
            Thread.sleep(30_000);
            String dmesgout = AdbUtils.runCommandLine("dmesg", getDevice());
            assertNotMatchesMultiLine(
                    "CVE-2018-13919.*?[tT]ainted.*?ipa3_reset_rt.*?ipa3_ioctl", dmesgout);
        }
    }

    /**
     * CVE-2019-2333
     */
    @RootPermissionTest(minPatchLevel = "2019-05")
    @Test
    public void testPocCVE_2019_2333() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/ipa")) {
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2019-2333", getDevice(), 60);
        }
    }
}
