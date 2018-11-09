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
import com.android.tradefed.log.LogUtil.CLog;
import org.junit.Test;
import org.junit.runner.RunWith;

public class Poc17_12 extends SecurityTestCase {

    /**
     * b/36385715
     */
    @RootPermissionTest(minPatchLevel = "2017-12")
    public void testPocCVE_2017_0675() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/port")) {
          AdbUtils.runCommandLine("cat /dev/port", getDevice());
        }
    }
}
