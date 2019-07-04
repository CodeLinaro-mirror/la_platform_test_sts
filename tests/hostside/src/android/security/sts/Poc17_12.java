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
    @RootPermissionTest(minPatchLevel = "2017-12")
    @Test
    public void testPocCVE_2017_9716() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("dmesg -c" , getDevice());
        AdbUtils.runPoc("CVE-2017-9716", getDevice(), 60);
        String dmesg = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine("qbt1000.{0,50}failed to load", dmesg);
    }

    /**
     *  b/37240993
     */
    @RootPermissionTest(minPatchLevel = "2017-12")
    @Test
    public void testPocCVE_2017_13167() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPoc("CVE-2017-13167", getDevice(), 300);
    }

    /**
     *  b/36604779
     */
    @RootPermissionTest(minPatchLevel = "2017-12")
    @Test
    public void testPocCVE_2017_0675() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/port")) {
          AdbUtils.runCommandLine("cat /dev/port", getDevice());
        }
    }

    /**
    * CVE-2017-14897
    */
    @RootPermissionTest(minPatchLevel = "2017-12")
    @Test
    public void testPocCVE_2017_14897() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runPocNoOutput("CVE-2017-14897", getDevice(), 60);
    }

    /**
     * b/72325990
     */
    @RootPermissionTest(minPatchLevel = "2017-12")
    @Test
    public void testPocCVE_2017_6276() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("logcat -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2017-6276", getDevice(), 60);
        String logcat = AdbUtils.runCommandLine("logcat -d", getDevice());
        assertNotMatchesMultiLine(
            "Fatal signal 11.*?>>> /system/bin/mediaserver <<<", logcat);
    }

}
