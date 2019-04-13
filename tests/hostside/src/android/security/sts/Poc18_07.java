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
public class Poc18_07 extends SecurityTestCase {

    /**
     * b/77238656
     */
    @RootPermissionTest(minPatchLevel = "2018-07")
    @Test
    public void testPocCVE_2018_9420() throws Exception {
        enableAdbRoot(getDevice());
        try (AutoCloseable mallocDebug =
                AdbUtils.withProperty("libc.debug.malloc.options", "fill", getDevice())) {
            boolean retCode = AdbUtils.runPocCheckExitCode("Bug-77238656", getDevice(), 30);
            assertFalse("Metadata padding is not empty", retCode);
        }
    }

    /**
     * b/77237570
     */
    @RootPermissionTest(minPatchLevel = "2018-07")
    @Test
    public void testPocCVE_2018_9421() throws Exception {
        enableAdbRoot(getDevice());
        boolean retCode = AdbUtils.runPocCheckExitCode("CVE-2018-9421", getDevice(), 30);
        assertFalse("Heap leak in flattenable binder parcel", retCode);
    }

    /**
     * b/111211498
     */
    @RootPermissionTest(minPatchLevel = "2018-07")
    @Test
    public void testPocCVE_2018_5838() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("logcat -c", getDevice());
        for (int it = 0; it < 20; it++) {
            AdbUtils.runCommandLine("service call vrmanager 6 i32 1", getDevice());
            AdbUtils.runCommandLine("service call vrmanager 7 s16 andro5",
                                    getDevice());
        }
        Thread.sleep(1000);
        String logcat = AdbUtils.runCommandLine("logcat -d", getDevice());
        assertNotMatchesMultiLine(
                "name: surfaceflinger  >>> /system/bin/surfaceflinger <<<"
                + ".*signal 11 \\(SIGSEGV\\)", logcat);
    }
}
