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

import static org.junit.Assert.*;

import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc18_08 extends SecurityTestCase {

    /**
     *  b/35139833
     */
    @RootPermissionTest(minPatchLevel = "2018-08")
    @Test
    public void testPocCVE_2017_8261() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev*")) {
          AdbUtils.runPocNoOutput("Bug-35139833", getDevice(), 60);
        }
    }

    /**
     * b/112277301
     */
    @RootPermissionTest(minPatchLevel = "2018-08")
    @Test
    public void testPocCVE_2018_11819() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.enableWifi(getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11819", getDevice(), 60);
    }
}
