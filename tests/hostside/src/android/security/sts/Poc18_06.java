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
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc18_06 extends SecurityTestCase {

    /**
     *  b/63144992
     */
    @RootPermissionTest(minPatchLevel = "2018-06")
    @Test
    public void testPocCVE_2018_9409() throws Exception {
        enableAdbRoot(getDevice());
        int exitCode = AdbUtils.runCommandGetExitCode("vndservice", getDevice());
        if(exitCode == 0){
          AdbUtils.runCommandLine("logcat -c" , getDevice());
          AdbUtils.runCommandLine("vndservice call display.qservice 36 s16 sdlkfjsadlfkjasdf",
                                  getDevice());
          String output = AdbUtils.runCommandLine("logcat -d", getDevice());
          assertNotMatchesMultiLine(".*>>> /vendor/bin/hw/android.hardware.graphics.composer@.* " +
                                    "<<<[^\\n]*\\n[^\\n]*signal 11 \\(SIGSEGV\\).*", output);
        }
    }

    /**
     *  b/34276203
     */
    @RootPermissionTest(minPatchLevel = "2018-06")
    @Test
    public void testPocCVE_2017_0564() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/ion")) {
            AdbUtils.runPocNoOutput("CVE-2017-0564", getDevice(), 60);
        }
    }
}
