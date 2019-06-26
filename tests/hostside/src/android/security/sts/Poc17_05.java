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

import android.platform.test.annotations.RootPermissionTest;

@RootPermissionTest
public class Poc17_05 extends SecurityTestCase {

   /**
     *  b/34389303
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCVE_2017_0612() throws Exception {
        if (containsDriver(getDevice(), "/dev/qseecom")) {
            enableAdbRoot(getDevice());
            AdbUtils.runCommandLine("dmesg -c", getDevice());
            AdbUtils.runPocNoOutput("CVE-2017-0612", getDevice(), 60);
            String dmesg = AdbUtils.runCommandLine("dmesg", getDevice());
            assertNotMatchesMultiLine("QSEECOM: qseecom_mdtp_cipher_dip: error allocating", dmesg);
        }
    }

    /**
     * b/72459929
     */
    @RootPermissionTest(minPatchLevel = "2017-05")
    public void testPocCVE_2016_10294() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-10294", getDevice(), 350);
    }

}
