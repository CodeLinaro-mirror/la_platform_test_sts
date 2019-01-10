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

import static org.junit.Assert.*;
import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc18_09 extends SecurityTestCase {

    /**
     * b/77486542
     */
    @RootPermissionTest(minPatchLevel = "2018-09")
    @Test
    public void testPocCVE_2018_9427() throws Exception {
        enableAdbRoot(getDevice());
        String output = AdbUtils.runPoc("Bug-77486542", getDevice(), 30);
        assertNotMatchesMultiLine("77486542", output);
    }

    /**
     * b/79376389
     */
    @RootPermissionTest(minPatchLevel = "2018-09")
    @Test
    public void testPocCVE_2018_9411() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2018-9411", getDevice(), 30);
    }

    /**
     * b/113527286
     */
    @RootPermissionTest(minPatchLevel = "2018-09")
    @Test
    public void testPocCVE_2017_18314() throws Exception {
        enableAdbRoot(getDevice());
        String platform =
                AdbUtils.runCommandLine("getprop ro.board.platform", getDevice());
        platform = platform.trim().toLowerCase();
        /* Accessing the a memory region
         * can result unknown behavior in other than 8998 chipset.
         */
        String chipsetList = "msm8998";
        if (chipsetList.contains(platform) &&
                containsDriver(getDevice(), "/dev/mem")) {
            AdbUtils.runPocAssertExitStatusNotVulnerable(
                    "CVE-2017-18314", getDevice(),
                    60); // Vulnerable device would assert
            getDevice().waitForDeviceAvailable(
                    90000); // Non-vulnerable device would crash
            updateKernelStartTime();
        }
    }
}
