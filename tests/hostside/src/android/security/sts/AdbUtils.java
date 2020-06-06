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

import com.android.compatibility.common.util.CrashUtils;
import com.android.ddmlib.IShellOutputReceiver;
import com.android.ddmlib.NullOutputReceiver;
import com.android.ddmlib.CollectingOutputReceiver;
import com.android.tradefed.device.DeviceNotAvailableException;
import com.android.tradefed.device.ITestDevice;
import com.android.tradefed.device.IFileEntry;
import com.android.tradefed.testtype.DeviceTestCase;
import com.android.tradefed.log.LogUtil.CLog;

import android.platform.test.annotations.RootPermissionTest;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.regex.Pattern;
import java.util.regex.Matcher;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Scanner;
import java.util.concurrent.TimeUnit;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import static org.junit.Assert.*;
import static org.junit.Assume.*;
import static org.hamcrest.CoreMatchers.*;

public class AdbUtils {

    public static final int EXIT_SUCCESS = 0;
    public static final int EXIT_FAILURE = 1;
    public static final int EXIT_VULNERABLE = 113;

    final static String TMP_PATH = "/data/local/tmp/";
    final static int TIMEOUT_SEC = 9 * 60;
    final static String RESOURCE_ROOT = "/";
    final static Pattern[] mallocDebugErrorPatterns = {
            Pattern.compile("HAS A CORRUPTED FRONT GUARD", Pattern.MULTILINE),
            Pattern.compile("HAS A CORRUPTED REAR GUARD", Pattern.MULTILINE),
            Pattern.compile("USED AFTER FREE", Pattern.MULTILINE),
            Pattern.compile("leaked block of size", Pattern.MULTILINE),
            Pattern.compile("UNKNOWN POINTER \\(free\\)", Pattern.MULTILINE),
            Pattern.compile("HAS INVALID TAG", Pattern.MULTILINE),
        };
    final static String regexSpecialChars = "<([{\\^-=$!|]})?*+.>";
    @SuppressWarnings("InvalidPatternSyntax") // the errorprone test is incorrect for the following
    final static String regexSpecialCharsEscaped = regexSpecialChars.replaceAll(".", "\\\\$0");
    final static Pattern regexSpecialCharsEscapedPattern =
            Pattern.compile("[" + regexSpecialCharsEscaped + "]");

    /** Runs a commandline on the specified device
     *
     * @param command the command to be ran
     * @param device device for the command to be ran on
     * @return the console output from running the command
     */
    public static String runCommandLine(String command, ITestDevice device) throws Exception {
        return device.executeShellCommand(command);
    }

    /**
     * Pushes and runs a binary to the selected device
     *
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @return the console output from the binary
     */
    public static String runPoc(String pocName, ITestDevice device) throws Exception {
        return runPoc(pocName, device, SecurityTestCase.TIMEOUT_NONDETERMINISTIC);
    }

    /**
     * Pushes and runs a binary to the selected device
     *
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param timeout time to wait for output in seconds
     * @return the console output from the binary
     */
    public static String runPoc(String pocName, ITestDevice device, int timeout) throws Exception {
        return runPoc(pocName, device, timeout, null);
    }

    /**
     * Pushes and runs a binary to the selected device
     *
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param timeout time to wait for output in seconds
     * @param arguments the input arguments for the poc
     * @return the console output from the binary
     */
    public static String runPoc(String pocName, ITestDevice device, int timeout, String arguments)
            throws Exception {
        CollectingOutputReceiver receiver = new CollectingOutputReceiver();
        runPoc(pocName, device, timeout, arguments, receiver);
        return receiver.getOutput();
    }

    /**
     * Pushes and runs a binary to the selected device and ignores any of its output.
     *
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param timeout time to wait for output in seconds
     */
    public static void runPocNoOutput(String pocName, ITestDevice device, int timeout)
            throws Exception {
        runPocNoOutput(pocName, device, timeout, null);
    }

    /**
     * Pushes and runs a binary with arguments to the selected device and
     * ignores any of its output.
     *
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param timeout time to wait for output in seconds
     * @param arguments input arguments for the poc
     */
    public static void runPocNoOutput(String pocName, ITestDevice device, int timeout,
            String arguments) throws Exception {
        runPoc(pocName, device, timeout, arguments, null);
    }

    /**
     * Pushes and runs a binary with arguments to the selected device and
     * ignores any of its output.
     *
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param timeout time to wait for output in seconds
     * @param arguments input arguments for the poc
     * @param receiver the type of receiver to run against
     */
    public static void runPoc(String pocName, ITestDevice device, int timeout,
            String arguments, IShellOutputReceiver receiver) throws Exception {
        assertPocExecutable(pocName, device);
        if (receiver == null) {
            receiver = new NullOutputReceiver();
        }
        if (arguments == null) {
            arguments = "";
        }
        device.executeShellCommand(TMP_PATH + pocName + " " + arguments,
                receiver, timeout, TimeUnit.SECONDS, 0);
    }

    /**
     * Assert the poc is executable
     * @param pocName name of the poc binary
     * @param device device to be ran on
     */
    private static void assertPocExecutable(String pocName, ITestDevice device) throws Exception {
        String fullPocPath = TMP_PATH + pocName;
        device.executeShellCommand("chmod 777 " + fullPocPath);
        assertEquals("'" + pocName + "' must exist and be readable.", 0,
                runCommandGetExitCode("test -r " + fullPocPath, device));
        assertEquals("'" + pocName + "'poc must exist and be writable.", 0,
                runCommandGetExitCode("test -w " + fullPocPath, device));
        assertEquals("'" + pocName + "'poc must exist and be executable.", 0,
                runCommandGetExitCode("test -x " + fullPocPath, device));
    }

    /**
     * Gets the pid of a process in a way appropriate to the current branch.
     *
     * @param processName name of the process who's pid will be fetched.
     *                    it can be a complete process name or a substring of
     *                    process name, which is unique to that process.
     *                    string should not be escaped for regex special characters.
     * @param device the device to be ran on
     * @return The pid of the given process if it exists or empty if it does not
     */
    public static Optional<Integer> pidOf(String processName, ITestDevice device)
        throws Exception {

        /** Since process name is used for pattern matching of grep command
         *  output, all special characters need to be escaped.
         */
        String escapedProcessName = escapeRegexSpecialChars(processName);

        /**
         * The pidof command will only work in cases where the 'processName'
         * specified is the name same as displayed in "ps" command and not the
         * actual binary name. However the displayed process name is not same
         * as binary name for all cases.
         * E.g - For media codec process, "media.codec" is the displayed
         * process name, "android.hardware.media.omx@1.0-service" is the
         * binary name. pidof command expects "media.codec", but 'processName'
         * given is "android.hardware.media.omx@1.0-service".
         * Hence 'ps -AoPID,USER,CMDLINE' used instead to handle all cases.
         * The [^]] prefix is being used for the grep command to avoid
         * the case where the output of ps includes the grep command itself.
         */
        String cmdOut = device.executeShellCommand(
                "ps -AoPID,USER,CMDLINE | grep '[^]]" + escapedProcessName + "'");

        /**
         * .hasNextInt() checks if the next token can be parsed as an
         * integer, not if any remaining token is an integer.
         * Example command: $ ps -AoPID,USER,CMDLINE | grep '[^]]mediaserver'
         * Out: 826 media        /system/bin/mediaserver
         * The first field of the output is the PID, which is needed to
         * restart the process.
         */
        Scanner s = new Scanner(cmdOut).useDelimiter("\\D+");
        if (s.hasNextInt()) {
            return Optional.of(s.nextInt());
        } else {
            CLog.w("Could not find pid for process: " + processName);
            return Optional.empty();
        }
    }

    /**
     * Restart a process at the beginning and end of a test
     *
     * @param process the name of the process to restart
     * @param device the device to use
     * @return An object that will restart the process again when it is closed
     */
    public static AutoCloseable withProcessRestart(String process, ITestDevice device)
        throws Exception {
      return new AutoCloseable() {
          @Override
          public void close() throws Exception {
              if (!tryRestart()) {
                  CLog.w("Failed to restart process after test run. This "
                      + "may impact the performance of future runs (depending "
                      + "on why it was restarted).");
              }
          }

          public AutoCloseable init(String process, ITestDevice device) throws Exception {
              this.process = process;
              this.device = device;
              if (tryRestart()) {
                  return this;
              }
              else {
                  throw new RuntimeException("Failed to restart process!");
              }
          }

          protected boolean tryRestart() throws Exception {
            Optional<Integer> pid = pidOf(process, device);
            if (pid.isPresent()) {
                String result = device.executeShellCommand("kill -9 " + pid.get().toString());
                if (!result.isEmpty()) {
                  CLog.w("Could not restart process: " + process);
                  return false;
                }

                TimeUnit.SECONDS.sleep(1);
                return true;
            } else {
                return false;
            }
          }

          private String process;
          private ITestDevice device;
      }.init(process, device);
    }

    /**
     * Set the value of a property until return is closed
     *
     * @param name the name of the property to set
     * @param value the value that the property should be set to
     * @param device the device to use
     * @return If enabling malloc debug succeeded: an object that will disable
     *         malloc debug when closed.  If enabling malloc debug did not
     *         succeed: null.
     **/
    public static AutoCloseable withProperty(String name, String value, ITestDevice device)
        throws Exception {
        return new AutoCloseable() {
            @Override
            public void close() throws Exception {
                setProperty(oldValue);
            }

            public AutoCloseable init(String name, String value,
                    ITestDevice device) throws Exception {
                this.name = name;
                this.device = device;
                this.oldValue = device.executeShellCommand("getprop " + quote(name)).trim();

                setProperty(value);
                return this;
            }

            private void setProperty(String value) throws Exception {
                device.executeShellCommand("setprop " + quote(name) + " " + quote(value));
            }

            private String quote(String str) {
                if (str == null) {
                    return "\"\"";
                }
                else {
                    return '"' + str + '"';
                }
            }

            private String name;
            private String oldValue;
            private ITestDevice device;
        }.init(name, value, device);
    }

    /**
     * Enables malloc debug on a given process, until the return is closed and asserts that
     * there are no malloc debug errors
     *
     * @param processName the name of the process to run with libc malloc debug
     * @param mallocDebugOption the desired value for libc.debug.malloc.options
     * @param device the device to use
     * @return If enabling malloc debug succeeded returns an object that will
     *         disable malloc debug when closed. If enabling malloc debug did
     *         not succeed returns null.
     */
    public static AutoCloseable withLibcMallocDebug(String processName, String mallocDebugOption,
            ITestDevice device) throws Exception {
        return AdbUtils.withLibcMallocDebug(processName, mallocDebugOption, device, true);
    }

    /**
     * Enables malloc debug on a given process, until the return is closed and asserts that
     * there are no malloc debug errors
     *
     * @param processName the name of the process to run with libc malloc debug
     * @param mallocDebugOption the desired value for libc.debug.malloc.options
     * @param device the device to use
     * @param isProcessRestartRequired flag to indicate if restart of the process is required
     * @return If enabling malloc debug succeeded returns an object that will
     *         disable malloc debug when closed. If enabling malloc debug did
     *         not succeed returns null.
     */
    public static AutoCloseable withLibcMallocDebug(String processName, String mallocDebugOption,
            ITestDevice device, boolean isProcessRestartRequired) throws Exception {
        return new AutoCloseable() {
            @Override
            public void close() throws Exception {
                propOptions.close();
                propProgram.close();
                if(isProcessRestartRequired) {
                    procRestart.close();
                }
                assertNoMallocDebugErrors(device);
            }

            public AutoCloseable init(String processName,
                    String mallocDebugOption, ITestDevice device) throws Exception {
                propProgram = withProperty("libc.debug.malloc.program", processName, device);
                propOptions = withProperty("libc.debug.malloc.options", mallocDebugOption, device);

                if(isProcessRestartRequired) {
                    try {
                        procRestart = withProcessRestart(processName, device);
                    } catch (RuntimeException re) {
                        return null;
                    }
                }
                runCommandLine("logcat -c", device);
                return this;
            }

            private AutoCloseable propProgram;
            private AutoCloseable propOptions;
            private AutoCloseable procRestart;
        }.init(processName, mallocDebugOption, device);
    }

    /**
     * Pushes and installs an apk to the selected device
     *
     * @param pathToApk a string path to apk from the /res folder
     * @param device device to be ran on
     * @return the output from attempting to install the apk
     */
    public static String installApk(String pathToApk, ITestDevice device) throws Exception {

        String fullResourceName = pathToApk;
        File apkFile = File.createTempFile("apkFile", ".apk");
        try {
            apkFile = extractResource(fullResourceName, apkFile);
            return device.installPackage(apkFile, true);
        } finally {
            apkFile.delete();
        }
    }

    /**
     * Extracts a resource and pushes it to the device
     *
     * @param fullResourceName a string path to resource from the res folder
     * @param deviceFilePath the remote destination absolute file path
     * @param device device to be ran on
     */
    public static void pushResource(String fullResourceName, String deviceFilePath,
                                    ITestDevice device) throws Exception {
        File resFile = File.createTempFile("CTSResource", "");
        try {
            resFile = extractResource(fullResourceName, resFile);
            device.pushFile(resFile, deviceFilePath);
        } finally {
            resFile.delete();
        }
    }

    /**
     * Pushes the specified files to the specified destination directory
     *
     * @param inputFiles files required as input
     * @param inputFilesDestination destination directory to which input files are
     *        pushed
     * @param device device to be run on
     */
    public static void pushResources(String[] inputFiles, String inputFilesDestination,
            ITestDevice device) throws Exception {
        if (inputFiles == null || inputFilesDestination == null) {
            throw new IllegalArgumentException(
                    "Can't push resources: input files or destination is null");
        }
        for (String tempFile : inputFiles) {
            pushResource(RESOURCE_ROOT + tempFile, inputFilesDestination + tempFile, device);
        }
    }

    /**
     * Removes the specified files from the specified destination directory
     *
     * @param inputFiles files required as input
     * @param inputFilesDestination destination directory where input files are
     *        present
     * @param device device to be run on
     */
    public static void removeResources(String[] inputFiles, String inputFilesDestination,
            ITestDevice device) throws Exception {
        if (inputFiles == null || inputFilesDestination == null) {
            throw new IllegalArgumentException(
                    "Can't remove resources: input files or destination is null");
        }
        for (String tempFile : inputFiles) {
            runCommandLine("rm " + inputFilesDestination + tempFile, device);
        }
    }

   /**
     * Extracts the binary data from a resource and writes it to a temp file
     */
    private static File extractResource(String fullResourceName, File file) throws Exception {
        try (InputStream in = AdbUtils.class.getResourceAsStream(fullResourceName);
            OutputStream out = new BufferedOutputStream(new FileOutputStream(file))) {
            if (in == null) {
                throw new IllegalArgumentException("Resource not found: " + fullResourceName);
            }
            byte[] buf = new byte[65536];
            int chunkSize;
            while ((chunkSize = in.read(buf)) != -1) {
                out.write(buf, 0, chunkSize);
            }
            return file;
        }

    }

    /**
     * Utility function to help check the exit code of a shell command
     */
    public static int runCommandGetExitCode(String cmd, ITestDevice device) throws Exception {
        long time = System.currentTimeMillis();
        String exitStatus = runCommandLine(
                "(" + cmd + ") > /dev/null 2>&1; echo $?", device).trim();
        time = System.currentTimeMillis() - time;
        try {
            return Integer.parseInt(exitStatus);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(String.format(
                    "Could not get the exit status (%s) for '%s' (%d ms).",
                    exitStatus, cmd, time));
        }
    }

    /**
     * Pushes and runs a binary to the selected device and checks exit code
     * Return code 113 is used to indicate the vulnerability
     *
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param timeout time to wait for output in seconds
     */
    @Deprecated
    public static boolean runPocCheckExitCode(String pocName, ITestDevice device,
                                              int timeout) throws Exception {
      //Refer to go/asdl-sts-guide Test section for knowing the significance of 113 code
      return runPocGetExitStatus(pocName, device, timeout) == EXIT_VULNERABLE;
    }

    /**
     * Pushes and runs a binary to the device and returns the exit status.
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param timeout time to wait for output in seconds
     */
    public static int runPocGetExitStatus(String pocName, ITestDevice device, int timeout)
            throws Exception {
       return runPocGetExitStatus(pocName, null, device, timeout);
    }

    /**
     * Pushes and runs a binary to the device and returns the exit status.
     * @param pocName name of the poc binary
     * @param arguments input arguments for the poc
     * @param device device to be run on
     * @param timeout time to wait for output in seconds
     */
    public static int runPocGetExitStatus(String pocName, String arguments, ITestDevice device,
            int timeout) throws Exception {
        assertPocExecutable(pocName, device);
        CollectingOutputReceiver receiver = new CollectingOutputReceiver();
        String cmd = TMP_PATH + pocName + " " + arguments + " > /dev/null 2>&1; echo $?";
        long time = System.currentTimeMillis();
        device.executeShellCommand(cmd, receiver, timeout, TimeUnit.SECONDS, 0);
        time = System.currentTimeMillis() - time;
        String exitStatus = receiver.getOutput().trim();
        try {
            return Integer.parseInt(exitStatus);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(String.format(
                    "Could not get the exit status (%s) for '%s' (%d ms).",
                    exitStatus, cmd, time));
        }
    }

    /**
     * Pushes and runs a binary and asserts that the exit status isn't 113: vulnerable.
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param timeout time to wait for output in seconds
     */
    public static void runPocAssertExitStatusNotVulnerable(
            String pocName, ITestDevice device, int timeout) throws Exception {
        runPocAssertExitStatusNotVulnerable(pocName, null, device, timeout);
    }

    /**
     * Pushes and runs a binary and asserts that the exit status isn't 113: vulnerable.
     * @param pocName name of the poc binary
     * @param arguments input arguments for the poc
     * @param device device to be ran on
     * @param timeout time to wait for output in seconds
     */
    public static void runPocAssertExitStatusNotVulnerable(String pocName, String arguments,
            ITestDevice device, int timeout) throws Exception {
        assertTrue("PoC returned exit status 113: vulnerable",
                runPocGetExitStatus(pocName, arguments, device, timeout) != 113);
    }

    /**
     * Runs a command and asserts that the exit status isn't 113: vulnerable.
     * @param command command to run
     * @param device device to be ran on
     */
    public static void runCommandAssertExitStatusNotVulnerable(String command, ITestDevice device)
            throws Exception {
        assertTrue("Cmd returned exit status 113: vulnerable",
                runCommandGetExitCode(command, device) != 113);
    }

    /**
     * Runs the poc binary and asserts that there are no security crashes that match the expected
     * process pattern.
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param processPatternStrings a Pattern string to match the crash tombstone process
     */
    public static void runPocAssertNoCrashes(String pocName, ITestDevice device,
            String... processPatternStrings) throws Exception {
        runPocAssertNoCrashes(pocName, device,
                new CrashUtils.Config().setProcessPatterns(processPatternStrings));
    }

    /**
     * Runs the poc binary and asserts that there are no security crashes that match the expected
     * process pattern.
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param config a crash parser configuration
     */
    public static void runPocAssertNoCrashes(String pocName, ITestDevice device,
            CrashUtils.Config config) throws Exception {
        runPocAssertNoCrashes(pocName, device, null, config);
    }

    /**
     * Runs the poc binary and asserts that there are no security crashes that match the expected
     * process pattern, including arguments when running.
     * @param pocName name of the poc binary
     * @param device device to be ran on
     * @param arguments input arguments for the poc
     * @param config a crash parser configuration
     */
    public static void runPocAssertNoCrashes(String pocName, ITestDevice device, String arguments,
            CrashUtils.Config config) throws Exception {
        AdbUtils.runCommandLine("logcat -c", device);
        AdbUtils.runPocNoOutput(pocName, device,
                SecurityTestCase.TIMEOUT_NONDETERMINISTIC, arguments);
        assertNoCrashes(device, config);
    }

    /**
     * Runs the poc binary and asserts following 3 conditions.
     *  1. There are no security crashes in the binary.
     *  2. There are no security crashes that match the expected process pattern.
     *  3. The exit status isn't 113 (Code 113 is used to indicate the vulnerability condition).
     *
     * @param binaryName name of the binary
     * @param arguments arguments for running the binary
     * @param device device to be run on
     * @param processPatternStrings a Pattern string (other than binary name) to match the crash
     *        tombstone process
     */
    public static void runPocAssertNoCrashesNotVulnerable(String binaryName, String arguments,
            ITestDevice device, String... processPatternStrings) throws Exception {
        runPocAssertNoCrashesNotVulnerable(binaryName, arguments, null, null, device,
                processPatternStrings);
    }

    /**
     * Runs the poc binary and asserts following 3 conditions.
     *  1. There are no security crashes in the binary.
     *  2. There are no security crashes that match the expected process pattern.
     *  3. The exit status isn't 113 (Code 113 is used to indicate the vulnerability condition).
     *
     * @param binaryName name of the binary
     * @param arguments arguments for running the binary
     * @param inputFiles files required as input
     * @param inputFilesDestination destination directory to which input files are
     *        pushed
     * @param device device to be run on
     * @param processPatternStrings a Pattern string (other than binary name) to match the crash
     *        tombstone process
     */
    public static void runPocAssertNoCrashesNotVulnerable(String binaryName, String arguments,
            String inputFiles[], String inputFilesDestination, ITestDevice device,
            String... processPatternStrings) throws Exception {
        if (inputFiles != null && inputFilesDestination != null) {
            pushResources(inputFiles, inputFilesDestination, device);
        }
        runCommandLine("logcat -c", device);
        try {
            runPocAssertExitStatusNotVulnerable(binaryName, arguments, device, TIMEOUT_SEC);
        } catch (IllegalArgumentException e) {
            /*
             * Since 'runPocGetExitStatus' method raises IllegalArgumentException upon
             * hang/timeout, catching the exception here and ignoring it. Hangs are of
             * Moderate severity and hence patches may not be ported. This piece of code can
             * be removed once 'runPocGetExitStatus' is updated to handle hangs.
             */
            CLog.w("Ignoring IllegalArgumentException: " + e);
        } finally {
            if (inputFiles != null && inputFilesDestination != null) {
                removeResources(inputFiles, inputFilesDestination, device);
            }
        }
        List<String> processPatternList = new ArrayList<>();
        if (processPatternStrings != null && processPatternStrings.length > 0) {
            processPatternList.addAll(Arrays.asList(processPatternStrings));
        }
        processPatternList.add(binaryName);
        String[] processPatternStringsWithSelf = new String[processPatternList.size()];
        processPatternList.toArray(processPatternStringsWithSelf);
        assertNoCrashes(device, processPatternStringsWithSelf);
    }

    /**
     * Runs the specified command and asserts following 2 conditions.
     *  1. There are no security crashes that match the expected process pattern.
     *  2. The exit status isn't 113 (Code 113 is used to indicate the vulnerability condition).
     *
     * @param command Command string
     * @param inputFiles files required as input
     * @param inputFilesDestination destination directory to which input files are
     *        pushed
     * @param device device to be run on
     * @param processPatternStrings a Pattern string to match the crash tombstone process
     */
    public static void runCommandAssertNoCrashesNotVulnerable(String command, String inputFiles[],
            String inputFilesDestination, ITestDevice device, String... processPatternStrings)
            throws Exception {
        if (inputFiles != null && inputFilesDestination != null) {
            pushResources(inputFiles, inputFilesDestination, device);
        }
        runCommandLine("logcat -c", device);
        try {
            runCommandAssertExitStatusNotVulnerable(command, device);
        } finally {
            if (inputFiles != null && inputFilesDestination != null) {
                removeResources(inputFiles, inputFilesDestination, device);
            }
        }
        assertNoCrashes(device, processPatternStrings);
    }

    /** Raises assert exception upon malloc debug error occurrence
    *
    * @param device device to be run on
    */
    public static void assertNoMallocDebugErrors(ITestDevice device) throws Exception {
        StringBuilder mallocDebugErrorString = new StringBuilder();
        boolean errorPresent = false;
        String logcat = runCommandLine("logcat -d *:S malloc_debug:V", device);
        for (Pattern p : mallocDebugErrorPatterns) {
            if (p.matcher(logcat).find()) {
                errorPresent = true;
                Scanner scanner = new Scanner(logcat);
                while (scanner.hasNextLine()) {
                    String line = scanner.nextLine();
                    if (line.contains(p.pattern())) {
                        mallocDebugErrorString.append("Malloc Debug pattern \"" + p.pattern()
                                + "\" found in \"" + line + "\"\n");
                    }
                }
                scanner.close();
            }
        }
        if (errorPresent) {
            throw new AssertionError(mallocDebugErrorString.toString());
        }
    }

    /**
     * Dumps logcat and asserts that there are no security crashes that match the expected process.
     * By default, checks min crash addresses
     * pattern. Ensure that adb logcat -c is called beforehand.
     * @param device device to be ran on
     * @param processPatternStrings a Pattern string to match the crash tombstone process
     */
    public static void assertNoCrashes(ITestDevice device, String... processPatternStrings)
            throws Exception {
        assertNoCrashes(device, new CrashUtils.Config().setProcessPatterns(processPatternStrings));
    }

    /**
     * Dumps logcat and asserts that there are no security crashes that match the expected process
     * pattern. Ensure that adb logcat -c is called beforehand.
     * @param device device to be ran on
     * @param checkMinAddress if the minimum fault address should be respected
     * @param processPatternStrings a Pattern string to match the crash tombstone process
     */
    public static void assertNoCrashes(ITestDevice device, CrashUtils.Config config) throws Exception {
        String logcat = AdbUtils.runCommandLine("logcat -d *:S DEBUG:V", device);

        JSONArray crashes = CrashUtils.addAllCrashes(logcat, new JSONArray());
        JSONArray securityCrashes = CrashUtils.matchSecurityCrashes(crashes, config);

        if (securityCrashes.length() == 0) {
            return; // no security crashes detected
        }

        StringBuilder error = new StringBuilder();
        error.append("Security crash detected:\n");
        error.append("Process patterns:");
        for (Pattern pattern : config.getProcessPatterns()) {
            error.append(String.format(" '%s'", pattern.toString()));
        }
        error.append("\nCrashes:\n");
        for (int i = 0; i < crashes.length(); i++) {
            try {
                JSONObject crash = crashes.getJSONObject(i);
                error.append(String.format("%s\n", crash));
            } catch (JSONException e) {}
        }
        fail(error.toString());
    }
    /**
     * checks the wifi connection status
     *
     * @param device device to be ran on
     * @return true if device connected to Wifi access point
     */
    private static boolean isWifiConnected(ITestDevice device) throws Exception {
        if (!device.isWifiEnabled()) {
            return false;
        }

        // NativeDevice does not expose isValidIp() from WifiHelper. Reimplementing.
        String ip = device.getIpAddress();
        if (ip == null || ip.equals("0.0.0.0")) {
            return false;
        }
        return true;
    }

    /**
     * Asserts the wifi connection status is connected.
     *
     * Implementated using isWifiConnected() and provides a helpful error message when failing.
     * Because STS can reboot a device immediately before running a test, wifi might not be
     * connected before the test runs. We poll wifi until we hit a timeout or wifi is connected.
     *
     * @param device device to be ran on
     */
    public static void assertWifiConnected(ITestDevice device) throws Exception {
        String hardwareFeatures = runCommandLine("pm list features | grep hardware", device);
        assumeThat("Wi-Fi hardware not detected",
                hardwareFeatures, containsString("feature:android.hardware.wifi"));

        // attempts for approximately 15 seconds.
        for (int i = 0; i < 15; i++) {
            if (isWifiConnected(device)) {
                return;
            }

            // fallback if the above wifi check doesn't work. b/155314296
            String wifiConnectivity =
                    runCommandLine("dumpsys connectivity | grep 'type: WIFI'", device);
            if (wifiConnectivity.contains("CONNECTED/CONNECTED")) {
                return;
            }
            Thread.sleep(1000);
        }
        throw new AssertionError(
                "This test requires a Wi-Fi connection on-device. "
              + "Please consult the CTS setup guide: "
              + "https://source.android.com/compatibility/cts/setup#wifi\n"
              + "Also ensure \"Stay Awake\" is enabled in developer options: "
              + "https://source.android.com/compatibility/cts/setup#config_device");
    }

    /**
     * Enable wifi on device
     *
     * @param device device to be ran on
     */
    public static void enableWifi(ITestDevice device) throws Exception {
        device.executeShellCommand("svc wifi enable");
    }

    /**
     * Insert a kernel module with module parameters
     *
     * @param path module name with absolute path
     * @param params module parameters
     */
    public static boolean loadModule(String path, String params, ITestDevice device)
            throws Exception {
        String result = device.executeShellCommand("ls -Zl " + path);
        if (!result.contains("No such file or directory") && params != null && !params.isEmpty()) {
            device.executeShellCommand("insmod" + " " + path + " " + params);
            TimeUnit.SECONDS.sleep(1);
            return true;
        }
        return false;
    }

    /**
     * Insert a kernel module
     *
     * @param path module name with absolute path
     */
    public static boolean loadModule(String path, ITestDevice device) throws Exception {
        String result = device.executeShellCommand("ls -Zl " + path);
        if (!result.contains("No such file or directory")) {
            device.executeShellCommand("insmod" + " " + path);
            TimeUnit.SECONDS.sleep(1);
            return true;
        }
        return false;
    }

    /**
     * Disable wifi on device
     *
     * @param device device to be ran on
     */
    public static void disableWifi(ITestDevice device) throws Exception {
        device.executeShellCommand("svc wifi disable");
        TimeUnit.SECONDS.sleep(1);
    }

    /**
     * Remove a kernel module
     *
     * @param modulename module name
     * @param device device to be ran on
     */
    public static void unloadModule(String modulename, ITestDevice device) throws Exception {
        device.executeShellCommand("rmmod" + " " + modulename);
        TimeUnit.SECONDS.sleep(1);
    }

    /**
     * Checks if the device CPU implementer is Qualcomm.
     *
     * Implementation compares the /proc/cpuinfo output for the CPU implementer.
     * If the CPU implementer is 0x51, return true.
     *
     * Source: Section D13.2.87, ARM Architecture Reference Manual ARMv8
     *
     * @param device the device to check if Qualcomm.
     */
    public static boolean isQualcomm(ITestDevice device) throws Exception {

        /* example output:
         *
         * processor	: 0
         * Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32
         * CPU implementer	: 0x51
         * CPU architecture: 8
         * CPU variant	: 0x2
         * CPU part	: 0x201
         * CPU revision	: 0
         */
        String implementer = runCommandLine("cat /proc/cpuinfo | grep \"CPU implementer\"", device);
        return implementer.trim().endsWith("0x51");
    }

    /**
     * Escapes regex special characters in the given string
     *
     * @param testString string for which special characters need to be escaped
     *
     * @return string with escaped special charcters
     */
    public static String escapeRegexSpecialChars(String testString) {
        Matcher m = regexSpecialCharsEscapedPattern.matcher(testString);
        return m.replaceAll("\\\\$0");
    }

    /**
     * Returns file entry of the specified file, loaded by the specified process name substring
     *
     * @param processSubstring complete process name or a substring of process name, which is unique
     *                       to that process
     *                       string should not be escaped for regex special characters.
     * @param fileNamePatternStrings file loaded by the process
     *                               string should be escaped for regex special characters.
     * @param device device to be run on
     * @return If path of the file exists on the device, file entry is returned,
     *         else null is returned
     */
    public static IFileEntry findFileLoadedByProcess(String processSubstring,
            String fileNamePatternStrings, ITestDevice device) throws Exception {
        IFileEntry fileEntry = null;
        Optional<Integer> pid = pidOf(processSubstring, device);
        if (pid.isPresent()) {
            String openFile = runCommandLine("lsof -p " + pid.get().toString() + " | grep '[^]]"
                    + fileNamePatternStrings + "'", device).trim();
            Scanner s = new Scanner(openFile).useDelimiter("\\s+");
            Pattern fileNamePattern = Pattern.compile(fileNamePatternStrings);
            while (s.hasNext()) {
                String subString = s.next();
                if (fileNamePattern.matcher(subString).find()) {
                    fileEntry = device.getFileEntry(subString.trim());
                    break;
                }
            }
        }
        return fileEntry;
    }

    /**
     * Returns file entry of the process whose name matches the specified substring
     *
     * @param processSubstring complete process name or a substring of process name, which is unique
     *                       to that process
     *                       string should not be escaped for regex special characters.
     * @param device device to be run on
     * @return If matching process exists on device, file entry is returned,
     *         else null is returned
     */
    public static IFileEntry findFilefromProcessSubstring(String processSubstring,
            ITestDevice device) throws Exception {
        IFileEntry fileEntry = null;
        Optional<Integer> pid = pidOf(processSubstring, device);
        if (pid.isPresent()) {
            String path = runCommandLine("readlink /proc/" + pid.get().toString() + "/exe", device);
            fileEntry = device.getFileEntry(path.trim());
        }
        return fileEntry;
    }
}
