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

@RootPermissionTest
public class Poc17_03 extends SecurityTestCase {

    /**
     *  b/33547247
     */
    @RootPermissionTest(minPatchLevel = "2017-03")
    public void testPocCVE_2017_0535() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/rt5506")) {
          //All vulnerable devices have this audio file
          String command1 = "am start -a android.intent.action.VIEW -d " +
                            "file:///system/media/audio/ringtones/Atria.ogg " +
                            "-t audio/ogg";
          String command2 = "input keyevent 4";
          AdbUtils.runCommandLine(command1, getDevice());
          AdbUtils.runPocNoOutput("CVE-2017-0535", getDevice(), 60);
          AdbUtils.runCommandLine(command2, getDevice());
        }
    }

    /**
     * b/63852675
     */
    @RootPermissionTest(minPatchLevel = "2017-03")
    public void testPocCve_2016_8477() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/v4l-subdev0")) {
            assertFalse(
                AdbUtils.runPocCheckExitCode("CVE-2016-8477", getDevice(), 60));
        }
    }

    /**
     *  b/28760543
     */
    @RootPermissionTest(minPatchLevel = "2017-03")
    public void testPocCVE_2016_3892() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug")) {
          assertFalse(AdbUtils.runPocCheckExitCode("CVE-2016-3892", getDevice(), 60));
        }
    }
}
