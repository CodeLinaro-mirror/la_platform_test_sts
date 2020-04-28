/*
 * Copyright (C) 2020 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy of
 * the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations under
 * the License.
 */

package android.security.sts;

import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;
import com.android.tradefed.log.LogUtil.CLog;
import com.android.tradefed.device.ITestDevice;
import com.android.tradefed.device.IFileEntry;
import java.util.Optional;

@RunWith(DeviceJUnit4ClassRunner.class)
public class TestMedia extends SecurityTestCase {

    final static int DEFAULT_GUARD_SIZE = 1024;

    /******************************************************************************
     * To prevent merge conflicts, add tests for O below this comment, before any
     * existing test methods
     ******************************************************************************/

    /**
     * b/116615297
     * Vulnerability Behaviour: UAF in mediaextractor - detection using malloc debug
     */
    @RootPermissionTest(minPatchLevel = "2018-12")
    @Test
    public void testPocCVE_2018_9553() throws Exception {
        String inputFiles[] = {"cve_2018_9553.mkv"};
        enableAdbRoot(getDevice());
        String processPatternStrings[] = {"mediaextractor", "media\\.extractor"};
        try (AutoCloseable mallocDebug = AdbUtils.withLibcMallocDebug("mediaex",
                "backtrace guard=" + DEFAULT_GUARD_SIZE, getDevice())) {
            if (mallocDebug == null) {
                CLog.e("Could not restart mediaextractor");
            } else {
                AdbUtils.runPocAssertNoCrashesNotVulnerable("CVE-2018-9553",
                        "-s " + AdbUtils.TMP_PATH + inputFiles[0], inputFiles, AdbUtils.TMP_PATH,
                        getDevice(), processPatternStrings);
            }
        }
    }

    /**
     * b/123237974
     * Vulnerability Behaviour: UAF in audioserver - detection using malloc debug
     */
    @RootPermissionTest(minPatchLevel = "2019-06")
    @Test
    public void testPocCVE_2019_2096() throws Exception {
        enableAdbRoot(getDevice());
        String processName = null;
        IFileEntry fileEntry =
                AdbUtils.findFilefromProcessSubstring("android.hardware.audio", getDevice());
        if (fileEntry != null) {
            processName = fileEntry.getName();
        } else {
            processName = "audioserver";
        }
        try (AutoCloseable mallocDebug =
                AdbUtils.withLibcMallocDebug(processName, "backtrace free_track", getDevice())) {
            if (mallocDebug == null) {
                CLog.e("Could not restart " + processName);
            } else {
                /*
                 * sleep is added so that after enabling malloc debug, audioserver comes to a
                 * stable state before the PoC is run
                 */
                Thread.sleep(30000);
                AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2019-2096", getDevice(),
                        AdbUtils.TIMEOUT_SEC);
                Thread.sleep(5000);
                String processPatternStrings[] = {AdbUtils.escapeRegexSpecialChars(processName)};
                AdbUtils.assertNoCrashes(getDevice(), true, processPatternStrings);
            }
        }
    }

    /******************************************************************************
     * To prevent merge conflicts, add tests for P below this comment, before any
     * existing test methods
     ******************************************************************************/


    /******************************************************************************
     * To prevent merge conflicts, add tests for Q below this comment, before any
     * existing test methods
     ******************************************************************************/


}
