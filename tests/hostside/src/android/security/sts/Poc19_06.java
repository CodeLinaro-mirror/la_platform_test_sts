/*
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
public class Poc19_06 extends SecurityTestCase {

    /**
     * CVE-2019-2252
     */
    @RootPermissionTest(minPatchLevel = "2019-06")
    @Test
    public void testPocCVE_2019_2252() throws Exception {
        /**
         * Non StageFright test. Crash in video FW while playing video
         */
        AdbUtils.pushResource("/cve_2019_2252.mp4", "/sdcard/cve_2019_2252.mp4", getDevice());
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        getDevice().executeShellCommand("input keyevent KEYCODE_WAKEUP");
        getDevice().disableKeyguard();
        AdbUtils.runCommandLine("am start -a android.intent.action.VIEW -t video/mp4 -d "
                                + "file:///sdcard/cve_2019_2252.mp4",getDevice());
        Thread.sleep(5000);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        getDevice().nonBlockingReboot(); // recover device from bad state
        getDevice().waitForDeviceAvailable(120_000);
        updateKernelStartTime();
        assertNotMatchesMultiLine(
                "msm_vidc.*?SFR Message from FW: QC_IMAGE_VERSION_STRING=VIDEO", dmesgOut);
    }
}
