/**
 * Copyright (C) 2017 The Android Open Source Project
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
public class Poc17_11 extends SecurityTestCase {

    /**
     * b/34705430
     */
    @RootPermissionTest(minPatchLevel = "2017-11")
    public void testPocCVE_2017_6264() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(),
                           "/sys/devices/virtual/thermal/cooling_device2/cur_state")) {
            AdbUtils.runPocNoOutput("CVE-2017-6264", getDevice(), 60);
        }
    }

    /**
     * b/36575870
     */
    @RootPermissionTest(minPatchLevel = "2017-11")
    public void testPocCVE_2017_9690() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/qbt1000")){
          AdbUtils.runPoc("CVE-2017-9690", getDevice(), 60);
        }
    }

    /**
     * b/36492827
     */
    @RootPermissionTest(minPatchLevel = "2017-11")
    public void testPocCVE_2017_9702() throws Exception {
        enableAdbRoot(getDevice());
            if (containsDriver(getDevice(), "/dev/v4l-subdev*")) {
            getDevice().executeShellCommand("rm /sys/fs/pstore/*");
            AdbUtils.runPocNoOutput("Bug-36492827", getDevice(), 60);
            boolean notAvailable = getDevice().waitForDeviceNotAvailable(120_000); // 2 minutes
            if (!notAvailable) {
              getDevice().nonBlockingReboot(); // NSI bug b/116507244 causes instability.
            }
            getDevice().waitForDeviceAvailable(120_000); // 2 minutes
            updateKernelStartTime();
            String ramoopsOut = getDevice().executeShellCommand("cat /sys/fs/pstore/console-ramoops");
            assertNotMatchesMultiLine("Unable to handle kernel NULL pointer dereference", ramoopsOut);
            getDevice().executeShellCommand("rm /sys/fs/pstore/*");
        }
    }
}
