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

import static org.junit.Assert.*;
import static org.junit.Assume.*;
import static org.hamcrest.CoreMatchers.*;

import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc19_11 extends SecurityTestCase {

    /**
     * Bug-140879284
     */
    @RootPermissionTest(minPatchLevel = "2019-11")
    @Test
    public void testPocBug_140879284() throws Exception {
        enableAdbRoot(getDevice());
        int status = AdbUtils.runPocGetExitStatus("Bug-140879284", getDevice(), 60);

        // fail if EXIT_VULNERABLE
        assertThat("The test has determined that the device is vulnerable to this CVE.",
                status, not(AdbUtils.EXIT_VULNERABLE));

        // skip with a warning message but still passes the test
        assumeThat("WARNING: Unable to validate the patch status of this CVE.",
                status, equalTo(AdbUtils.EXIT_SUCCESS));
    }

    /**
     * b/141498870
     */
    @RootPermissionTest(minPatchLevel = "2019-11")
    @Test
    public void testPocCVE_2019_2203() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertNoCrashes(
          "CVE-2019-2203", getDevice(), "android\\.hardware\\.drm@\\d\\.\\d-service");
    }

    /**
     * b/144766455
     */
    @RootPermissionTest(minPatchLevel = "2019-11")
    @Test
    public void testPocBug_144766455() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertExitStatusNotVulnerable("Bug-144766455", getDevice(), 300);
    }

    /**
     * b/144507096
     */
    @RootPermissionTest(minPatchLevel = "2019-11")
    @Test
    public void testPocBug_144507096() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertExitStatusNotVulnerable("Bug-144507096", getDevice(), 300);
    }
}
