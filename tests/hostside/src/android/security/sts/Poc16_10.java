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

import com.android.tradefed.device.CollectingOutputReceiver;
import com.android.tradefed.device.DeviceNotAvailableException;
import com.android.tradefed.device.ITestDevice;
import com.android.tradefed.testtype.DeviceTestCase;

import android.platform.test.annotations.RootPermissionTest;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Scanner;

@RootPermissionTest
public class Poc16_10 extends SecurityTestCase {

    //High
    /**
     *  b/32919560
     */
    @RootPermissionTest
    public void testPocCVE_2016_3935() throws Exception {
      enableAdbRoot(getDevice());
      if(containsDriver(getDevice(), "/dev/qce")) {
        AdbUtils.runPoc("CVE-2016-3935", getDevice(), 120);
      }
    }
    //High
    /**
     *  b/30537088
     */
    @RootPermissionTest
    public void testPocCVE_2016_6672() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/devices/soc.0/f9924000.i2c/i2c-2/2-0020/input/input0/rmidev")) {
            AdbUtils.runPoc("CVE-2016-6672", getDevice(), 60);
        }
    }
    //High
    /**
     *  b/29513227
     */
    @RootPermissionTest
    public void testPocCVE_2016_3903() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/v4l-subdev0")) {
            AdbUtils.runPoc("CVE-2016-3903", getDevice(), 60);
        }
    }
    //High
    /**
     *  b/30141991
     */
    @RootPermissionTest
    public void testPocCVE_2016_3940() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/rmi0")) {
            AdbUtils.runPoc("CVE-2016-3940", getDevice(), 60);
        }
    }
    //High
    /**
     *  b/29157595
     */
    @RootPermissionTest
    public void testPocCVE_2016_3931() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/dev/qseecom")) {
            AdbUtils.runPoc("CVE-2016-3931", getDevice(), 60);
        }
    }
    //High
    /**
     *  b/28760138
     */
    @RootPermissionTest
    public void testPocCVE_2016_3930() throws Exception {
        enableAdbRoot(getDevice());
        if(containsDriver(getDevice(), "/sys/kernel/debug/mmc0/mmc0:0001/test")) {
            AdbUtils.runPoc("CVE-2016-3930", getDevice(), 60);
        }
    }
}
