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
public class Poc20_02 extends SecurityTestCase {

    /**
     * Bug-148223871
     */
    @RootPermissionTest(minPatchLevel = "2020-02")
    @Test
    public void testPocBug_148223871() throws Exception {
        enableAdbRoot(getDevice());
        try (AutoCloseable mallocDebug =
                AdbUtils.withLibcMallocDebug("", "rear_guard", getDevice())) {
            if (mallocDebug == null) {
                CLog.e("Could not enable malloc debug!");
            } else {
                AdbUtils.runCommandLine("logcat -c" , getDevice());
                AdbUtils.runPocNoOutput("Bug-148223871", getDevice(), 30);
                String logcatOut = AdbUtils.runCommandLine("logcat -d", getDevice());
                assertNotMatchesMultiLine("HAS A CORRUPTED REAR GUARD", logcatOut);
            }
        }
    }
}

