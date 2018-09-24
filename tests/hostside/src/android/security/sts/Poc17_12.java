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
import com.android.tradefed.log.LogUtil.CLog;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc17_12 extends SecurityTestCase {

    /**
     *  b/63868627
     */
    @RootPermissionTest
    @Test
    public void testPocCVE_2017_9716() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c" , getDevice());
        AdbUtils.runPoc("CVE-2017-9716", getDevice(), 60);
        String dmesg = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine(".*qbt1000.{0,50}failed to load.*", dmesg);
    }

    /**
     *  b/37240993
     */
    @RootPermissionTest
    @Test
    public void testPocCVE_2017_13167() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2017-13167", getDevice(), 300);
    }

    /**
     * b/36385715
     */
    @RootPermissionTest
    @Test
    public void testPocCVE_2017_0701() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.pushResource("/CVE-2017-0701.bin", "/data/local/tmp/CVE-2017-0701.bin",
                getDevice());
        try (AutoCloseable mallocDebug =
                AdbUtils.withLibcMallocDebug("", "rear_guard", getDevice())) {
            if (mallocDebug == null) {
                CLog.e("Could not enable malloc debug!");
            } else {
                AdbUtils.runCommandLine("logcat -c" , getDevice());
                AdbUtils.runPocNoOutput("CVE-2017-0701", getDevice(), 30);
                String logcatOut = AdbUtils.runCommandLine("logcat -d", getDevice());
                assertNotMatchesMultiLine("HAS A CORRUPTED REAR GUARD", logcatOut);
            }
        }
    }
}
