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

public class Poc17_02 extends SecurityTestCase {

   /**
     *  b/31707079
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    public void testPocCVE_2017_0449() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2017-0449", getDevice(), 60);
    }

    /**
     *  b/32871330
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    public void testPocCVE_2017_0442() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c" , getDevice());
        AdbUtils.runPoc("CVE-2017-0442", getDevice(), 60);
        Thread.sleep(1);
        String dmesg = AdbUtils.runCommandLine("dmesg",getDevice());
        assertNotMatches("[\\s\\n\\S]*Tainted[\\s\\n\\S]*", dmesg);
    }

   /**
    *  b/32454494
    */
    @RootPermissionTest(minPatchLevel = "2017-02")
    public void testPocCVE_2016_8419() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2016-8419", getDevice(), 60);
    }

   /**
     *  b/32636619
     */
    @RootPermissionTest(minPatchLevel = "2017-02")
    public void testPocCVE_2017_0429() throws Exception {
        if(containsDriver(getDevice(), "/dev/nvhost-as-gpu")) {
            enableAdbRoot(getDevice());
            AdbUtils.runPoc("CVE-2017-0429", getDevice(), 60);
        }
    }
}
