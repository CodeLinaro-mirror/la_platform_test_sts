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
import com.android.tradefed.log.LogUtil.CLog;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc20_03 extends SecurityTestCase {
    /**
     * Bug-148705132
     */
    @RootPermissionTest(minPatchLevel = "2020-03")
    @Test
    public void testPocBug_148705132() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertExitStatusNotVulnerable("Bug-148705132", getDevice(), 30);
    }

    /**
     * Bug-147140917
     */
    @RootPermissionTest(minPatchLevel = "2020-03")
    @Test
    public void testPocBug_147140917() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertExitStatusNotVulnerable("Bug-147140917", getDevice(), 30);
    }

    /**
     * CVE-2020-0033
     */
    @RootPermissionTest(minPatchLevel = "2020-03")
    @Test
    public void testPocCVE_2020_0033() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertNoCrashes("CVE-2020-0033", getDevice(),
            "android\\.hardware\\.drm@\\d+?\\.\\d+?-service");
    }
}
