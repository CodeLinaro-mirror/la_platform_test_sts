/*
 * Copyright (C) 2018 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy of
 * the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations under
 * the License.
 */

package android.security.sts;

import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;
import com.android.tradefed.log.LogUtil.CLog;
import com.android.tradefed.device.ITestDevice;
import java.util.regex.Pattern;

@RunWith(DeviceJUnit4ClassRunner.class)
public class TestMediaCodec extends SecurityTestCase {

    final static int TIMEOUT_SEC = 9 * 60;
    final static String RESOURCE_ROOT = "/";
    final static String TMP_FILE_PATH = "/data/local/tmp/";
    final static String HEVCDEC_BINARY = "testhevcdec_sts";
    final static String AVCDEC_BINARY = "testavcdec_sts";
    final static String MPEG2DEC_BINARY = "testmpeg2dec_sts";

    /***********************************************************
     * To prevent merge conflicts, add HEVC decoder tests for N
     * below this comment, before any existing test methods
     ***********************************************************/


    /***********************************************************
     * To prevent merge conflicts, add HEVC decoder tests for O
     * below this comment, before any existing test methods
     ***********************************************************/

    @RootPermissionTest(minPatchLevel = "2017-11")
    @Test
    public void testPocBug_64893226() throws Exception {
        String inputFiles[] = {"bug_64893226.hevc"};
        enableAdbRoot(getDevice());
        runHevcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_64893226.hevc"
                + " --num_frames -1", getDevice(), null, 0);
    }

    /***********************************************************
     * To prevent merge conflicts, add AVC decoder tests for N
     * below this comment, before any existing test methods
     ***********************************************************/

    @RootPermissionTest
    @Test
    public void testPocBug_36996978() throws Exception {
        String inputFiles[] = {"bug_36996978.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_36996978.h264", getDevice(),
                null, 0);
    }

    /***********************************************************
     * To prevent merge conflicts, add AVC decoder tests for O
     * below this comment, before any existing test methods
     ***********************************************************/

    @RootPermissionTest(minPatchLevel = "2017-09")
    @Test
    public void testPocBug_36006815() throws Exception {
        String inputFiles[] = {"bug_36006815.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_36006815.h264",
                getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-03")
    @Test
    public void testPocBug_33982658() throws Exception {
        String inputFiles[] = {"bug_33982658.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_33982658.h264",
                getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocBug_31999646() throws Exception {
        String inputFiles[] = {"bug_31999646.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_31999646.h264"
                + " --num_frames -1", getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocBug_37968755() throws Exception {
        String inputFiles[] = {"bug_37968755.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_37968755.h264"
                + " --num_frames -1", getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocBug_36998372() throws Exception {
        String inputFiles[] = {"bug_36998372.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_36998372.h264",
                getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-03")
    @Test
    public void testPocBug_33816782() throws Exception {
        String inputFiles[] = {"bug_33816782.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_33816782.h264",
                getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocBug_33974623() throws Exception {
        String inputFiles[] = {"bug_33974623.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_33974623.h264"
                + " --num_cores 3", getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocBug_33934721() throws Exception {
        String inputFiles[] = {"bug_33934721.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_33934721.h264", getDevice(),
                null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-03")
    @Test
    public void testPocBug_33351708() throws Exception {
        String inputFiles[] = {"bug_33351708.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_33351708.h264", getDevice(),
                null, 0);
    }

    /***********************************************************
     * To prevent merge conflicts, add MPEG2 decoder tests for N
     * below this comment, before any existing test methods
     ***********************************************************/


    /***********************************************************
     * To prevent merge conflicts, add MPEG2 decoder tests for O
     * below this comment, before any existing test methods
     ***********************************************************/

    @RootPermissionTest(minPatchLevel = "2017-11")
    @Test
    public void testPocBug_63125953() throws Exception {
        String inputFiles[] = {"bug_63125953.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_63125953.m2v"
                + " --num_frames -1", getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-10")
    @Test
    public void testPocBug_38207066() throws Exception {
        String inputFiles[] = {"bug_38207066.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_38207066.m2v"
                + " --save_output 0 --num_frames -1 --output out.yuv"
                + " --chroma_format YUV_420P --share_display_buf 0"
                + " --loopback 0 --display 0 --soc GENERIC",
                getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-11")
    @Test
    public void testPocBug_63316832() throws Exception {
        String inputFiles[] = {"bug_63316832.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_63316832.m2v"
                + " --num_frames -1", getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-12")
    @Test
    public void testPocBug_63874456() throws Exception {
        String inputFiles[] = {"bug_63874456.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_63874456.m2v"
                + " --num_frames -1 --num_cores 1 --max_wd 352 --max_ht 224"
                + " --arch ARM_NONEON", getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocBug_37273673() throws Exception {
        String inputFiles[] = {"bug_37273673.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_37273673.m2v"
                + " --num_frames -1 --num_cores 1 --max_wd 96 --max_ht 96",
                getDevice(), null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2018-03")
    @Test
    public void testPocBug_70399408() throws Exception {
        String inputFiles[] = {"bug_70399408.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_70399408.m2v"
                + " --num_frames -1 --share_display_buf 1", getDevice(),
                null, 0);
    }

    @RootPermissionTest(minPatchLevel = "2018-03")
    @Test
    public void testPocBug_70349612() throws Exception {
        String inputFiles[] = {"bug_70349612.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles,
                "--input " + TMP_FILE_PATH + "bug_70349612.m2v"
                + " --num_frames -1 --chroma_format YUV_420SP_UV"
                + " --share_display_buf 1", getDevice(), null, 0);
    }

    /**
     * Calls runDecodeTest with HEVC decoder binary name as argument
     *
     * @param inputFiles files required as input
     * @param arguments arguments for running the binary
     * @param device device to be run on
     * @param errPattern error patterns to be checked for
     * @param guardSize malloc debug guard size
     */
    public static void runHevcDecodeTest(String inputFiles[], String arguments,
            ITestDevice device, String errPattern[], int guardSize)
            throws Exception {
        runDecodeTest(HEVCDEC_BINARY, inputFiles, arguments, device, errPattern,
                guardSize);
    }

    /**
     * Calls runDecodeTest with MPEG2 decoder binary name as argument
     *
     * @param inputFiles files required as input
     * @param arguments arguments for running the binary
     * @param device device to be run on
     * @param errPattern error patterns to be checked for
     * @param guardSize Malloc debug guard size
     */
    public static void runMpeg2DecodeTest(String inputFiles[], String arguments,
            ITestDevice device, String errPattern[], int guardSize)
            throws Exception {
        runDecodeTest(MPEG2DEC_BINARY, inputFiles, arguments, device,
                errPattern, guardSize);
    }

    /**
     * Calls runDecodeTest with AVC decoder binary name as argument
     *
     * @param inputFiles files required as input
     * @param arguments arguments for running the binary
     * @param device device to be run on
     * @param errPattern error patterns to be checked for
     * @param guardSize Malloc debug guard size
     */
    public static void runAvcDecodeTest(String inputFiles[], String arguments,
            ITestDevice device, String errPattern[], int guardSize)
            throws Exception {
        runDecodeTest(AVCDEC_BINARY, inputFiles, arguments, device, errPattern,
                guardSize);
    }

    /**
     * Checks for linker errors
     *
     * @param binaryName name of the decoder binary
     * @param logcat String to be parsed
     */
    public static boolean isLinkerErrorPresent(String binaryName, String logcat)
            throws Exception {
        return Pattern
                .compile("CANNOT LINK EXECUTABLE \"" + TMP_FILE_PATH
                        + binaryName + "\"", Pattern.MULTILINE)
                .matcher(logcat).find();
    }

    /**
     * Raises assert exception upon malloc debug error occurence
     *
     * @param logcat String to be parsed
     */
    public static void checkMallocDebugError(String logcat) throws Exception {
        String errorList[] =
                {"HAS A CORRUPTED FRONT GUARD", "HAS A CORRUPTED REAR GUARD",
                        "USED AFTER FREE", "leaked block of size",
                        "UNKNOWN POINTER (free)", "HAS INVALID TAG"};

        for (int i = 0; i < errorList.length; i++) {
            assertFalse("malloc debug error found!", Pattern
                    .compile(errorList[i], Pattern.MULTILINE)
                    .matcher(logcat).find());
        }
    }

    /**
     * Checks for codec crash
     *
     * @param binaryName Name of the decoder binary
     * @param errPattern error patterns to be checked for
     * @param logcat String to be parsed
     */
    public static void checkCodecCrash(String binaryName, String errPattern[],
            String logcat) throws Exception {
        String genericCrashPattern[] = {
                "name: " + binaryName + "  >>> " + TMP_FILE_PATH + binaryName
                        + " <<<\n.*SIGABRT",
                "name: " + binaryName + "  >>> " + TMP_FILE_PATH + binaryName
                        + " <<<\n.*SIGSEGV"};
        AdbUtils.checkCrash(genericCrashPattern, logcat);
        if (errPattern != null) {
            AdbUtils.checkCrash(errPattern, logcat);
        }
    }

    /**
     * Pushes input files, runs the PoC and checks for crash and hang
     *
     * @param binaryName name of the decoder binary
     * @param inputFiles files required as input
     * @param arguments arguments for running the binary
     * @param device device to be run on
     * @param errPattern error patterns to be checked for
     * @param guardSize Malloc debug guard size
     */
    public static void runDecodeTest(String binaryName, String inputFiles[],
            String arguments, ITestDevice device, String errPattern[],
            int guardSize) throws Exception {
        if (inputFiles != null) {
            for (int i = 0; i < inputFiles.length; i++) {
                AdbUtils.pushResource(RESOURCE_ROOT + inputFiles[i],
                        TMP_FILE_PATH + inputFiles[i], device);
            }
        }
        String guardSizeStr = "";
        if (guardSize != 0) {
            guardSizeStr = "=" + guardSize;
        }
        try (AutoCloseable mallocDebug = AdbUtils.withLibcMallocDebug(
                binaryName, "backtrace guard" + guardSizeStr, device, false)) {
            if (mallocDebug != null) {
                AdbUtils.runCommandLine("logcat -c", device);
                AdbUtils.runWithTimeoutDeleteFiles(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            AdbUtils.runPocNoOutput(binaryName, device,
                                    TIMEOUT_SEC + 30, arguments);
                        } catch (Exception e) {
                            CLog.w("Exception: " + e.getMessage());
                        }
                    }
                }, TIMEOUT_SEC * 1000, device, inputFiles);
                String logcatOut = AdbUtils.runCommandLine("logcat -d", device);
                boolean linkerErrorFound =
                        isLinkerErrorPresent(binaryName, logcatOut);
                if (linkerErrorFound != true) {
                    checkMallocDebugError(logcatOut);
                    checkCodecCrash(binaryName, errPattern, logcatOut);
                }
            } else {
                CLog.e("Could not enable malloc debug for " + binaryName);
            }
        } catch (Exception e) {
            CLog.w("Exception: " + e.getMessage());
        }
    }
}
