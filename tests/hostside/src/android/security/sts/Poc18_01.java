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
 *
 */

package android.security.sts;

import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc18_01 extends SecurityTestCase {

  /**
   * CVE-2017-15849
   */
  @RootPermissionTest(minPatchLevel = "2018-01")
  @Test
  public void testPocCVE_2017_15849() throws Exception {
    enableAdbRoot(getDevice());
    AdbUtils.runCommandLine("logcat -c", getDevice());
    if(containsDriver(getDevice(), "/dev/graphics/fb0")) {
      AdbUtils.runPoc("CVE-2017-15849", getDevice(), 60);
      Thread.sleep(2000);
      String logcat = AdbUtils.runCommandLine("logcat -d", getDevice());
      assertNotMatchesMultiLine(
          "Fatal signal 11 \\(SIGSEGV\\).*>>> /system/bin/surfaceflinger <<<",
          logcat);
    }
  }
}
