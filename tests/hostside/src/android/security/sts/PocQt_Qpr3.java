/**
 * Copyright (C) 2020 The Android Open Source Project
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

import static org.junit.Assert.assertTrue;

import android.platform.test.annotations.RootPermissionTest;
import com.android.ddmlib.Log;
import com.android.tradefed.device.ITestDevice;
import com.android.tradefed.log.LogUtil.CLog;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import java.util.Optional;
import org.junit.Test;
import org.junit.runner.RunWith;


@RunWith(DeviceJUnit4ClassRunner.class)
public class PocQt_Qpr3 extends SecurityTestCase {

    /**
     * CVE-2020-0125
     * CVE-2020-0197
     */
    @RootPermissionTest(minPatchLevel = "QT-QPR3")
    @Test
    public void testPocCVE_2020_0125() throws Exception {
        ITestDevice device = getDevice();
        enableAdbRoot(device);
        String mode = AdbUtils.runCommandLine("getenforce", device);
        if (mode.startsWith("Enforcing")) {
            AdbUtils.runCommandLine("setenforce 0", device);
        }

        AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2020-0125", "clearkey", device, 60);
        AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2020-0125", "default", device, 60);

        if (mode.startsWith("Enforcing")) {
            AdbUtils.runCommandLine("setenforce 1", device);
        }
    }
}
