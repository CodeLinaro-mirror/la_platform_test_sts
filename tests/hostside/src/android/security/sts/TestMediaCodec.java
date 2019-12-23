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
                "--input " + AdbUtils.TMP_PATH + inputFiles[0] + " --num_frames -1", getDevice(),
                0);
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
        runAvcDecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0], getDevice(),
                0);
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
        runAvcDecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0], getDevice(),
                0);
    }

    @RootPermissionTest(minPatchLevel = "2017-03")
    @Test
    public void testPocBug_33982658() throws Exception {
        String inputFiles[] = {"bug_33982658.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0], getDevice(),
                0);
    }

    @RootPermissionTest(minPatchLevel = "2017-02")
    @Test
    public void testPocBug_31999646() throws Exception {
        String inputFiles[] = {"bug_31999646.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + AdbUtils.TMP_PATH + inputFiles[0] + " --num_frames -1", getDevice(),
                0);
    }

    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocBug_37968755() throws Exception {
        String inputFiles[] = {"bug_37968755.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + AdbUtils.TMP_PATH + inputFiles[0] + " --num_frames -1", getDevice(),
                0);
    }

    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocBug_36998372() throws Exception {
        String inputFiles[] = {"bug_36998372.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0], getDevice(),
                0);
    }

    @RootPermissionTest(minPatchLevel = "2017-03")
    @Test
    public void testPocBug_33816782() throws Exception {
        String inputFiles[] = {"bug_33816782.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0], getDevice(),
                0);
    }

    @RootPermissionTest(minPatchLevel = "2017-07")
    @Test
    public void testPocBug_33974623() throws Exception {
        String inputFiles[] = {"bug_33974623.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles,
                "--input " + AdbUtils.TMP_PATH + inputFiles[0] + " --num_cores 3", getDevice(), 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-04")
    @Test
    public void testPocBug_33934721() throws Exception {
        String inputFiles[] = {"bug_33934721.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0], getDevice(),
                0);
    }

    @RootPermissionTest(minPatchLevel = "2017-03")
    @Test
    public void testPocBug_33351708() throws Exception {
        String inputFiles[] = {"bug_33351708.h264"};
        enableAdbRoot(getDevice());
        runAvcDecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0], getDevice(),
                0);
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
                "--input " + AdbUtils.TMP_PATH + inputFiles[0] + " --num_frames -1", getDevice(),
                0);
    }

    @RootPermissionTest(minPatchLevel = "2017-10")
    @Test
    public void testPocBug_38207066() throws Exception {
        String inputFiles[] = {"bug_38207066.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles,
                "--input " + AdbUtils.TMP_PATH + inputFiles[0]
                        + " --save_output 0 --num_frames -1 --output out.yuv"
                        + " --chroma_format YUV_420P --share_display_buf 0"
                        + " --loopback 0 --display 0 --soc GENERIC",
                getDevice(), 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-11")
    @Test
    public void testPocBug_63316832() throws Exception {
        String inputFiles[] = {"bug_63316832.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles,
                "--input " + AdbUtils.TMP_PATH + inputFiles[0] + " --num_frames -1", getDevice(),
                0);
    }

    @RootPermissionTest(minPatchLevel = "2017-12")
    @Test
    public void testPocBug_63874456() throws Exception {
        String inputFiles[] = {"bug_63874456.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0]
                + " --num_frames -1 --num_cores 1 --max_wd 352 --max_ht 224" + " --arch ARM_NONEON",
                getDevice(), 0);
    }

    @RootPermissionTest(minPatchLevel = "2017-08")
    @Test
    public void testPocBug_37273673() throws Exception {
        String inputFiles[] = {"bug_37273673.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0]
                + " --num_frames -1 --num_cores 1 --max_wd 96 --max_ht 96", getDevice(), 0);
    }

    @RootPermissionTest(minPatchLevel = "2018-03")
    @Test
    public void testPocBug_70399408() throws Exception {
        String inputFiles[] = {"bug_70399408.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0]
                + " --num_frames -1 --share_display_buf 1", getDevice(), 0);
    }

    @RootPermissionTest(minPatchLevel = "2018-03")
    @Test
    public void testPocBug_70349612() throws Exception {
        String inputFiles[] = {"bug_70349612.m2v"};
        enableAdbRoot(getDevice());
        runMpeg2DecodeTest(inputFiles, "--input " + AdbUtils.TMP_PATH + inputFiles[0]
                + " --num_frames -1 --chroma_format YUV_420SP_UV" + " --share_display_buf 1",
                getDevice(), 0);
    }

    /**
     * Calls runPocAssertNoCrashesNotVulnerable by enabling malloc debug on HEVC decoder binary
     *
     * @param inputFiles files required as input
     * @param arguments arguments for running the binary
     * @param device device to be run on
     * @param guardSize malloc debug guard size
     */
    public static void runHevcDecodeTest(String inputFiles[], String arguments, ITestDevice device,
            int guardSize) throws Exception {
        String guardSizeStr = "";
        if (guardSize != 0) {
            guardSizeStr = "=" + guardSize;
        }
        try (AutoCloseable mallocDebug = AdbUtils.withLibcMallocDebug(HEVCDEC_BINARY,
                "backtrace guard" + guardSizeStr, device, false)) {
            if (mallocDebug == null) {
                CLog.e("Could not enable malloc debug for " + HEVCDEC_BINARY);
            } else {
                AdbUtils.runPocAssertNoCrashesNotVulnerable(HEVCDEC_BINARY, arguments, inputFiles,
                        AdbUtils.TMP_PATH, device);
            }
        }
    }

    /**
     * Calls runPocAssertNoCrashesNotVulnerable by enabling malloc debug on MPEG2 decoder binary
     *
     * @param inputFiles files required as input
     * @param arguments arguments for running the binary
     * @param device device to be run on
     * @param guardSize malloc debug guard size
     */
    public static void runMpeg2DecodeTest(String inputFiles[], String arguments, ITestDevice device,
            int guardSize) throws Exception {
        String guardSizeStr = "";
        if (guardSize != 0) {
            guardSizeStr = "=" + guardSize;
        }
        try (AutoCloseable mallocDebug = AdbUtils.withLibcMallocDebug(MPEG2DEC_BINARY,
                "backtrace guard" + guardSizeStr, device, false)) {
            if (mallocDebug == null) {
                CLog.e("Could not enable malloc debug for " + MPEG2DEC_BINARY);
            } else {
                AdbUtils.runPocAssertNoCrashesNotVulnerable(MPEG2DEC_BINARY, arguments, inputFiles,
                        AdbUtils.TMP_PATH, device);
            }
        }
    }

    /**
     * Calls runPocAssertNoCrashesNotVulnerable by enabling malloc debug on AVC decoder binary
     *
     * @param inputFiles files required as input
     * @param arguments arguments for running the binary
     * @param device device to be run on
     * @param guardSize malloc debug guard size
     */
    public static void runAvcDecodeTest(String inputFiles[], String arguments, ITestDevice device,
            int guardSize) throws Exception {
        String guardSizeStr = "";
        if (guardSize != 0) {
            guardSizeStr = "=" + guardSize;
        }
        try (AutoCloseable mallocDebug = AdbUtils.withLibcMallocDebug(AVCDEC_BINARY,
                "backtrace guard" + guardSizeStr, device, false)) {
            if (mallocDebug == null) {
                CLog.e("Could not enable malloc debug for " + AVCDEC_BINARY);
            } else {
                AdbUtils.runPocAssertNoCrashesNotVulnerable(AVCDEC_BINARY, arguments, inputFiles,
                        AdbUtils.TMP_PATH, device);
            }
        }
    }
}
