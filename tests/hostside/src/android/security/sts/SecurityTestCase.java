/*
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

import static org.junit.Assert.*;

import com.android.ddmlib.Log.LogLevel;
import com.android.tradefed.device.DeviceNotAvailableException;
import com.android.tradefed.device.ITestDevice;
import com.android.tradefed.device.NativeDevice;
import com.android.tradefed.log.LogUtil.CLog;
import com.android.tradefed.testtype.IDeviceTest;
import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.Matcher;
import com.android.ddmlib.Log;
import java.util.concurrent.Callable;
import java.math.BigInteger;

public class SecurityTestCase implements IDeviceTest {

    private static final String LOG_TAG = "SecurityTestCase";
    private static final int RADIX_HEX = 16;

    protected static final int TIMEOUT_DEFAULT = 60;
    // account for the poc timer of 5 minutes (+15 seconds for safety)
    protected static final int TIMEOUT_NONDETERMINISTIC = 315;

    private long kernelStartTime;

    // JUnit requires @AfterClass methods to be static, so this can't be an instance variable.
    // Tradefed runs one thread per shard, so a thread-local variable to store which device is
    // being controlled at a time allows us to continue supporting device sharding while adding
    // post-test-class reboots.
    private static ThreadLocal<ITestDevice> sDevice = new ThreadLocal<ITestDevice>();

    private HostsideOomCatcher oomCatcher = new HostsideOomCatcher(this);
    private HostsideMainlineModuleDetector mainlineModuleDetector = new HostsideMainlineModuleDetector(this);

    /**
     * Waits for device to be online, marks the most recent boottime of the device
     */
    @Before
    public void setUp() throws Exception {
        getDevice().waitForDeviceAvailable();
        updateKernelStartTime();
        // TODO:(badash@): Watch for other things to track.
        //     Specifically time when app framework starts

        oomCatcher.start();
    }

    /**
     * Makes sure the phone is online, and the ensure the current boottime is within 2 seconds
     * (due to rounding) of the previous boottime to check if The phone has crashed.
     */
    @After
    public void tearDown() throws Exception {
        oomCatcher.stop(getDevice().getSerialNumber());

        try {
            getDevice().waitForDeviceAvailable(90 * 1000);
        } catch (DeviceNotAvailableException e) {
            // Force a disconnection of all existing sessions to see if that unsticks adbd.
            getDevice().executeAdbCommand("reconnect");
            getDevice().waitForDeviceAvailable(30 * 1000);
        }

        if (oomCatcher.isOomDetected()) {
            // we don't need to check kernel start time if we intentionally rebooted because oom
            updateKernelStartTime();
            switch (oomCatcher.getOomBehavior()) {
                case FAIL_AND_LOG:
                    fail("The device ran out of memory.");
                    break;
                case PASS_AND_LOG:
                    Log.logAndDisplay(Log.LogLevel.INFO, LOG_TAG, "Skipping test.");
                    break;
                case FAIL_NO_LOG:
                    fail();
                    break;
            }
        } else {
            long deviceTime = getDeviceUptime() + kernelStartTime;
            long hostTime = System.currentTimeMillis() / 1000;

            String ramoops = AdbUtils.runCommandLine(
                    "cat /sys/fs/pstore/console-ramoops 2> /dev/null", getDevice()).trim();
            assertTrue("Phone has had a hard reset" + (ramoops.isEmpty() ? "" : ":\n" + ramoops),
                    (hostTime - deviceTime) < 2);

            logAndTerminateTestProcesses();

            // TODO(badash@): add ability to catch runtime restart
            getDevice().disableAdbRoot();
        }
    }

    /**
     * Reboot the device once a test class completes to shrink failure domains caused by unstable
     * tests.
     */
    @AfterClass
    public static void postTestReboot() throws Exception {
        // TODO(b/74410388): Remove this once stability has improved
        // Unable to use getDevice here due to static scope
        ITestDevice device = sDevice.get();
        if (device != null) {
            CLog.logAndDisplay(LogLevel.INFO, "Rebooting device " + device.getSerialNumber());
            device.rebootUntilOnline();
            device.waitForDeviceAvailable();
            CLog.logAndDisplay(LogLevel.INFO,
                    "Device " + device.getSerialNumber() + " back online.");
        }
    }

    /** {@inheritDoc} */
    @Override
    public ITestDevice getDevice() {
        return sDevice.get();
    }

    /** {@inheritDoc} */
    @Override
    public void setDevice(ITestDevice device) {
        sDevice.set(device);
    }

    // TODO convert existing assertMatches*() to RegexUtils.assertMatches*()
    // b/123237827
    @Deprecated
    public void assertMatches(String pattern, String input) throws Exception {
        RegexUtils.assertContains(pattern, input);
    }

    @Deprecated
    public void assertMatchesMultiLine(String pattern, String input) throws Exception {
        RegexUtils.assertContainsMultiline(pattern, input);
    }

    @Deprecated
    public void assertNotMatches(String pattern, String input) throws Exception {
        RegexUtils.assertNotContains(pattern, input);
    }

    @Deprecated
    public void assertNotMatchesMultiLine(String pattern, String input) throws Exception {
        RegexUtils.assertNotContainsMultiline(pattern, input);
    }

    /**
     * Runs a provided function that collects a String to test against kernel pointer leaks.
     * The getPtrFunction function implementation must return a String that starts with the
     * pointer. i.e. "01234567". Trailing characters are allowed except for [0-9a-fA-F]. In
     * the event that the pointer appears to be vulnerable, a JUnit assert is thrown. Since kernel
     * pointers can be hashed, there is a possiblity the the hashed pointer overlaps into the
     * normal kernel space. The test re-runs to make false positives statistically insignificant.
     * When kernel pointers won't change without a reboot, provide a device to reboot.
     *
     * @param getPtrFunction a function that returns a string that starts with a pointer
     * @param deviceToReboot device to reboot when kernel pointers won't change
     */
    public void assertNotKernelPointer(Callable<String> getPtrFunction, ITestDevice deviceToReboot)
            throws Exception {
        String ptr = null;
        for (int i = 0; i < 4; i++) { // ~0.4% chance of false positive
            ptr = getPtrFunction.call();
            if (ptr == null) {
                return;
            }
            if (!isKptr(ptr)) {
                // quit early because the ptr is likely hashed or zeroed.
                return;
            }
            if (deviceToReboot != null) {
                deviceToReboot.nonBlockingReboot();
                deviceToReboot.waitForDeviceAvailable();
                updateKernelStartTime();
            }
        }
        fail("\"" + ptr + "\" is an exposed kernel pointer.");
    }

    private boolean isKptr(String ptr) {
        Matcher m = Pattern.compile("[0-9a-fA-F]*").matcher(ptr);
        if (!m.find() || m.start() != 0) {
           // ptr string is malformed
           return false;
        }
        int length = m.end();

        if (length == 8) {
          // 32-bit pointer
          BigInteger address = new BigInteger(ptr.substring(0, length), RADIX_HEX);
          // 32-bit kernel memory range: 0xC0000000 -> 0xffffffff
          // 0x3fffffff bytes = 1GB /  0xffffffff = 4 GB
          // 1 in 4 collision for hashed pointers
          return address.compareTo(new BigInteger("C0000000", RADIX_HEX)) >= 0;
        } else if (length == 16) {
          // 64-bit pointer
          BigInteger address = new BigInteger(ptr.substring(0, length), RADIX_HEX);
          // 64-bit kernel memory range: 0x8000000000000000 -> 0xffffffffffffffff
          // 48-bit implementation: 0xffff800000000000; 1 in 131,072 collision
          // 56-bit implementation: 0xff80000000000000; 1 in 512 collision
          // 64-bit implementation: 0x8000000000000000; 1 in 2 collision
          return address.compareTo(new BigInteger("ff80000000000000", RADIX_HEX)) >= 0;
        }

        return false;
    }

    /**
     * Check if a driver is present on a machine.
     * deprecated: use AdbUtils.stat() instead!
     */
    @Deprecated
    protected boolean containsDriver(ITestDevice mDevice, String driver) throws Exception {
        String result = mDevice.executeShellCommand("ls -Zl " + driver);
        if(result.contains("No such file or directory")) {
            return false;
        }
        return true;
    }

    /**
     * Use {@link NativeDevice#enableAdbRoot()} internally.
     *
     * The test methods calling this function should run even if enableAdbRoot fails, which is why
     * the return value is ignored. However, we may want to act on that data point in the future.
     */
    protected boolean enableAdbRoot(ITestDevice device) throws DeviceNotAvailableException {
        if (device.enableAdbRoot()) {
            return true;
        } else {
            CLog.e("\"enable-root\" set to false! " +
                    "Root is required to check if device is vulnerable.");
            return false;
        }
    }

    private long getDeviceUptime() throws DeviceNotAvailableException {
        String uptime = getDevice().executeShellCommand("cat /proc/uptime");
        return Long.parseLong(uptime.substring(0, uptime.indexOf('.')));
    }

    public void safeReboot() throws DeviceNotAvailableException {
        getDevice().nonBlockingReboot();
        getDevice().waitForDeviceAvailable();
        updateKernelStartTime();
    }

    /**
     * Allows a test to pass if called after a planned reboot.
     */
    public void updateKernelStartTime() throws DeviceNotAvailableException {
        long uptime = getDeviceUptime();
        kernelStartTime = (System.currentTimeMillis() / 1000) - uptime;
    }

    /**
     * Queries the device for any test binaries which are still running. Those found will be dumped
     * to stdout, then killed.
     */
    private void logAndTerminateTestProcesses() {
        ITestDevice device = getDevice();

        Set<String> danglingPgids = new HashSet<String>();

        try {
            // Get all pid, command pairs.
            String rawProcessList = device.executeShellCommand("ps -Ao pid,name,pgid");
            String[] processLines = rawProcessList.split("\n");

            // Extract all PIDs and commands. Format of line is "PID COMMAND"
            for (int i=0; i<processLines.length; ++i) {
                String[] tokens = processLines[i].trim().split("\\s+");
                if (3 != tokens.length) {
                    CLog.i("process entry doesn't tokenize as expected, skipping: " +
                            processLines[i]);
                    continue;
                }
                String pid = tokens[0];
                // Strip any brackets from the process name
                String name = tokens[1].replaceAll("\\[|\\]", "");
                String pgid = tokens[2];
                // All STS poc binaries are stored in /data/local/tmp
                if (name.startsWith("Bug") || name.startsWith("CVE")) {
                    danglingPgids.add(pgid);
                    CLog.w("Found dangling test process %s with PID %s, PGID %s", name, pid, pgid);
                }
            }
        } catch (DeviceNotAvailableException e) {
            CLog.logAndDisplay(LogLevel.ERROR,
                    "DeviceNotAvailableException encountered while querying device for " +
                    "dangling test processes.");
            return;
        }

        try {
            if (danglingPgids.size() > 0) {
                CLog.logAndDisplay(LogLevel.WARN, "Found " + danglingPgids.size() +
                        " dangling test process group(s). Terminating...");

                for (String pgid : danglingPgids) {
                    if (Long.parseLong(pgid) <= 1) {
                        CLog.e("PGID %s allegedly a dangling STS group, ignoring.", pgid);
                        continue;
                    }
                    String killCommand = "kill -9 -" + pgid;
                    CLog.i(killCommand);
                    String killOutput = device.executeShellCommand(killCommand);
                    CLog.i(killOutput);
              }
          }
        } catch (DeviceNotAvailableException e) {
            CLog.logAndDisplay(LogLevel.ERROR,
                    "DeviceNotAvailableException encountered while attempting to terminate " +
                    "dangling test processes.");
        }
    }

    public HostsideOomCatcher getOomCatcher() {
        return oomCatcher;
    }

    /**
     * Return true if a module is play managed.
     *
     * Example of skipping a test based on mainline modules:
     *  <pre>
     *  @Test
     *  public void testPocCVE_1234_5678() throws Exception {
     *      // This will skip the test if MODULE_METADATA mainline module is play managed.
     *      assumeFalse(moduleIsPlayManaged("com.google.android.captiveportallogin"));
     *      // Do testing...
     *  }
     *  * </pre>
     */
    boolean moduleIsPlayManaged(String modulePackageName) throws Exception {
        return mainlineModuleDetector.getPlayManagedModules().contains(modulePackageName);
    }
}
