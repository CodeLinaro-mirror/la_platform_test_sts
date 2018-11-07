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

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc18_03 extends SecurityTestCase {

    /**
     * b/70986337
     */
    @RootPermissionTest(minPatchLevel = "2018-03")
    @Test
    public void testPocCVE_2017_6281() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("setenforce 0 &&" +
                                "setprop libc.debug.malloc.program mediaserver &&" +
                                "setprop libc.debug.malloc.options \"backtrace guard\" &&" +
                                "kill $(pidof mediaserver)", getDevice());
        AdbUtils.runCommandLine("logcat -c", getDevice());
        AdbUtils.runPoc("CVE-2017-6281", getDevice(), 60);
        String out = AdbUtils.runCommandLine("logcat -d", getDevice());
        //Device must reboot to clear properties
        AdbUtils.runCommandLine("reboot", getDevice());
        //Wait for device to reboot
        getDevice().waitForDeviceAvailable(50*1000);
        updateKernelStartTime();
        assertNotMatchesMultiLine(".*HAS A CORRUPTED REAR GUARD.*", out);
    }

    /**
     * b/70526702
     */
    @RootPermissionTest(minPatchLevel = "2018-03")
    @Test
    public void testPocCVE_2017_13252() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("logcat -c", getDevice());
        AdbUtils.runPoc("CVE-2017-13252", getDevice(), 30);
        String output = AdbUtils.runCommandLine("logcat -d", getDevice());
        assertNotMatchesMultiLine(".*>>> /system/bin/mediadrmserver <<<[^\\n]*\\n" +
                                  "[^\\n]*signal 11 \\(SIGSEGV\\).*", output);
        // CTS begins the next test before device finishes rebooting,
        // Wait for device to reboot
        getDevice().waitForDeviceAvailable(60000);
    }

    /**
     * b/64893247
     */
    @RootPermissionTest(minPatchLevel = "2018-03")
    @Test
    public void testPocCVE_2017_6286() throws Exception {
        enableAdbRoot(getDevice());
        try (AutoCloseable mallocDebug =
                AdbUtils.withLibcMallocDebug("mediaserver", "backtrace guard", getDevice())) {
            if (mallocDebug == null) {
                CLog.e("Could not restart the media server!");
            } else {
                // This PoC does not hit consistently on newly flashed devices; to
                // overcome this the researcher PoC wrapped the exploit function in a
                // for loop. Putting it in java allows us to exit as soon as the PoC is
                // hit. This will not add a significant amount of time to tests on most
                // devices as the first thing the PoC does is load the
                // OMX.Nvidia.jpeg.encoder codec (the vulnerable component) and exits if
                // it is not found. The fix for this bug was to remove that codec.
                for (int i = 0; i < 16; ++i) {
                    AdbUtils.runCommandLine("logcat -c", getDevice());
                    AdbUtils.runPoc("CVE-2017-6286", getDevice());
                    String out = AdbUtils.runCommandLine("logcat -d", getDevice());
                    String offendingExpr = "malloc_debug:.*ALLOCATION 0x[0-9a-f]+" +
                        " SIZE [0-9]+ HAS A CORRUPTED REAR GUARD";
                    assertNotMatchesMultiLine(offendingExpr, out);
                }
            }
        }
    }
}
