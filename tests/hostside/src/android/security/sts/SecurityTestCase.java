/*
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

import static org.junit.Assert.*;

import com.android.ddmlib.Log.LogLevel;
import com.android.tradefed.device.DeviceNotAvailableException;
import com.android.tradefed.device.ITestDevice;
import com.android.tradefed.device.NativeDevice;
import com.android.tradefed.log.LogUtil.CLog;
import com.android.tradefed.testtype.IDeviceTest;
import java.util.regex.Pattern;
import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;

public class SecurityTestCase implements IDeviceTest {

  private long kernelStartTime;
  private ITestDevice mDevice;

  /** Waits for device to be online, marks the most recent boottime of the device */
  @Before
  public void setUp() throws Exception {
    updateKernelStartTime();
    // TODO:(badash@): Watch for other things to track.
    //     Specifically time when app framework starts
  }

  /**
   * Makes sure the phone is online, and the ensure the current boottime is within 2 seconds (due to
   * rounding) of the previous boottime to check if The phone has crashed.
   */
  @After
  public void tearDown() throws Exception {
    getDevice().waitForDeviceAvailable(120 * 1000);
    assertTrue(
        "Phone has had a hard reset",
        (System.currentTimeMillis() / 1000 - getUptime() - kernelStartTime < 2));
    // TODO(badash@): add ability to catch runtime restart
    getDevice().disableAdbRoot();
  }


  /**
   * Reboot the device once a test class completes to shrink failure domains caused by unstable
   * tests.
   */
  @AfterClass
  public static void postTestReboot() throws Exception {
    // TODO(b/74410388): Implement reboot
    // TODO(b/74410388): Remove this once stability has improved
    CLog.logAndDisplay(LogLevel.INFO, "TODO: Reboot the device");
  }

  /** {@inheritDoc} */
  @Override
  public ITestDevice getDevice() {
    return mDevice;
  }

  /** {@inheritDoc} */
  @Override
  public void setDevice(ITestDevice device) {
    mDevice = device;
  }

  public void assertMatches(String pattern, String input) throws Exception {
    assertTrue("Pattern not found", Pattern.matches(pattern, input));
  }

  public void assertNotMatches(String pattern, String input) throws Exception {
    assertFalse("Pattern found", Pattern.matches(pattern, input));
  }

  public void assertNotMatchesMultiLine(String pattern, String input) throws Exception {
    assertFalse("Pattern found", Pattern.compile(pattern, Pattern.DOTALL).matcher(input).matches());
  }

  /** Check if a driver is present on a machine */
  protected boolean containsDriver(ITestDevice mDevice, String driver) throws Exception {
    String result = mDevice.executeShellCommand("ls -Zl " + driver);
    if (result.contains("No such file or directory")) {
      return false;
    }
    return true;
  }

  /**
   * Use {@link NativeDevice#enableAdbRoot()} internally.
   *
   * <p>The test methods calling this function should run even if enableAdbRoot fails, which is why
   * the return value is ignored. However, we may want to act on that data point in the future.
   */
  protected boolean enableAdbRoot(ITestDevice mDevice) throws DeviceNotAvailableException {
    if (mDevice.enableAdbRoot()) {
      return true;
    } else {
      CLog.w("\"enable-root\" set to false! Root is required to check if device is vulnerable.");
      return false;
    }
  }

  public long getUptime() throws Exception {
    String cmdOut = getDevice().executeShellCommand("ps -p 1 -o ETIME");
    if (cmdOut == null || cmdOut.indexOf("ELAPSED\n") < 0) {
      getDevice().waitForDeviceAvailable(120 * 1000);
      cmdOut = getDevice().executeShellCommand("ps -p 1 -o ETIME");
    }

    return parseUptime(cmdOut);
  }

  /** Expected uptime format: \tELAPSED\n\t[[[dd-]hh:]mm:]ss\n */
  public long parseUptime(String uptime) {
    long result = 0L;
    int[] mult = {86400, 3600, 60, 1};
    String[] time = uptime.substring(uptime.indexOf("ELAPSED\n") + 8).trim().split("-|:");

    for (int i = time.length - 1; i >= 0; i--) {
      result += Long.parseLong(time[i]) * mult[(mult.length - time.length) + i];
    }
    return result;
  }

  /** Allows a STS test to pass if called after a planned reboot. */
  public void updateKernelStartTime() throws Exception {
    kernelStartTime = System.currentTimeMillis() / 1000 - getUptime();
  }
}
