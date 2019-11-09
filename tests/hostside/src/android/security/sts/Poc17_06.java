/**
 * Copyright (C) 2016 The Android Open Source Project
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
import static org.junit.Assert.*;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc17_06 extends SecurityTestCase {

    /**
     *  b/33751424
     */
    @RootPermissionTest(minPatchLevel = "2017-06")
    @Test
    public void testPocCVE_2017_7369() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/snd/controlC0")) {
          AdbUtils.runPoc("CVE-2017-7369", getDevice(), 60);
        }
    }
    /**
     *  b/34328139
     */
    @RootPermissionTest(minPatchLevel = "2017-06")
    @Test
    public void testPocCVE_2017_7370() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/mdss_rotator")) {
            AdbUtils.runPocNoOutput("Bug-34328139", getDevice(), 60);
        }
    }

    /**
     *  b/33452365
     */
    @RootPermissionTest(minPatchLevel = "2017-06")
    @Test
    public void testPocCVE_2017_7368() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/snd/pcmC0D16c")) {
            AdbUtils.runPoc("Bug-33452365", getDevice(), 60);
        }
    }

    /**
     *  b/34125463
     */
    @RootPermissionTest(minPatchLevel = "2017-06")
    @Test
    public void testPocCVE_2017_0579() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/graphics/fb0")) {
            AdbUtils.runPoc("CVE-2017-0579", getDevice(), 60);
        }
    }

    /**
     *  b/35047780
     */
    @RootPermissionTest(minPatchLevel = "2017-06")
    @Test
    public void testPocCVE_2017_8236_1() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/ipa")) {
            AdbUtils.runPoc("Bug-35047780", getDevice(), TIMEOUT_NONDETERMINISTIC);
        }
    }

    /**
     *  b/35048450
     */
    @RootPermissionTest(minPatchLevel = "2017-06")
    @Test
    public void testPocCVE_2017_8236_3() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/ipa")) {
          AdbUtils.runPoc("Bug-35048450", getDevice(), TIMEOUT_NONDETERMINISTIC);
        }
    }

    /**
     *  b/35047217
     */
    @RootPermissionTest(minPatchLevel = "2017-06")
    @Test
    public void testPocCVE_2017_8236_2() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/ipa")) {
          AdbUtils.runPoc("Bug-35047217", getDevice(), TIMEOUT_NONDETERMINISTIC);
        }
    }

    /**
     *  b/35644815
     */
    @RootPermissionTest(minPatchLevel = "2017-06")
    @Test
    public void testPocCVE_2017_0651() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/ion/clients/pids")) {
          assertFalse("VULNERABLE EXIT CODE FOUND", AdbUtils.runPocCheckExitCode("Bug-35644815",
                      getDevice(), 60));
        }
    }

    /**
     *  b/31796345
     */
    @RootPermissionTest(minPatchLevel = "2017-06")
    @Test
    public void testPocCVE_2017_0451() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/voice_svc")) {
            AdbUtils.runPoc("CVE-2017-0451", getDevice(), 60);
        }
    }

    /**
     * CVE-2016-5864
     */
    @RootPermissionTest(minPatchLevel = "2017-06")
    @Test
    public void testPocCVE_2016_5864() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/wcd-dsp-glink")) {
            AdbUtils.runCommandLine("dmesg -c", getDevice());
            AdbUtils.runPocNoOutput("CVE-2016-5864", getDevice(), 60);
            String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
            assertNotMatchesMultiLine("wdsp_glink_write: Link state is Down", dmesgOut);
        }
    }
}
