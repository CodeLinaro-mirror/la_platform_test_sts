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
public class Poc16_06 extends SecurityTestCase {

    /**
     *  b/27407865
     */
    @RootPermissionTest(minPatchLevel = "2016-06")
    @Test
    public void testPocCVE_2016_2465() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/mdp/perf/perf_mode")) {
            AdbUtils.runPoc("CVE-2016-2465", getDevice(), 60);
        }
    }

    /**
     *  b/27407629
     */
    @RootPermissionTest(minPatchLevel = "2016-06")
    @Test
    public void testPocCVE_2016_2489() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/mdp/perf/disable_panic")) {
            AdbUtils.runPoc("CVE-2016-2489", getDevice(), 60);
        }
    }

    /**
     *  26876409
     */
    @RootPermissionTest(minPatchLevel = "2016-06")
    @Test
    public void testPocCVE_2016_2066() throws Exception {
        if(containsDriver(getDevice(),"/dev/msm_hweffects")){
            enableAdbRoot(getDevice());
            AdbUtils.runCommandLine("dmesg -c" ,getDevice());
            AdbUtils.runPoc("CVE-2016-2066", getDevice(), 60);
            String result = AdbUtils.runCommandLine("dmesg", getDevice());

            // relying on dmesg output since we don't have any other signal or error code
            // to distinguish pass/fail scenarios
            assertMatches("[\\s\\n\\S]* param list out of boundary"+
                          "[\\s\\n\\S]*",result);
        }
    }

    /**
     * b/27531992
     */
    @RootPermissionTest(minPatchLevel = "2016-06")
    @Test
    public void testPocCVE_2016_2469() throws Exception {
        getOomCatcher().setHighMemoryTest();
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/snd/hwC0D10")) {
            // device reboots in vulnerable build
            AdbUtils.runPocNoOutput("CVE-2016-2469", getDevice(), 60);
        }
    }

    /**
     * b/27364029
     */
    @RootPermissionTest(minPatchLevel = "2016-06")
    @Test
    public void testPocCVE_2016_2062() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/kgsl-3d0")) {
            AdbUtils.runPocAssertExitStatusNotVulnerable("CVE-2016-2062", getDevice(), 60);
        }
    }
}
