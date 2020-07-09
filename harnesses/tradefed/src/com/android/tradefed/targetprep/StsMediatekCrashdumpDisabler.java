/*
 * Copyright (C) 2020 The Android Open Source Project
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

package com.android.tradefed.targetprep;

import com.android.ddmlib.Log.LogLevel;
import com.android.tradefed.build.IBuildInfo;
import com.android.tradefed.device.DeviceNotAvailableException;
import com.android.tradefed.device.ITestDevice;
import com.android.tradefed.log.LogUtil.CLog;

/**
 * Disable the Mediatek process dump. It interferes with the timeouts of some tests since the
 * process dump takes about 35 seconds. b/159142120
 */
public class StsMediatekCrashdumpDisabler implements ITargetPreparer, ITargetCleaner {

  /** {@inheritDoc} */
  @Override
  public void setUp(ITestDevice device, IBuildInfo buildInfo)
          throws TargetSetupError, BuildError, DeviceNotAvailableException {
      if (!"MTK".equals(device.getProperty("Build.BRAND"))) {
          return;
      }

      CLog.logAndDisplay(LogLevel.INFO, "Disabling the Mediatek process dump and rebooting.");
      device.enableAdbRoot();
      device.executeShellCommand("aeev -d directoff");
      device.executeShellCommand("aeev -d coreoff");
      device.nonBlockingReboot();
      device.waitForDeviceAvailable();
  }

  /** {@inheritDoc} */
  @Override
  public void tearDown(ITestDevice device, IBuildInfo buildInfo, Throwable e)
          throws DeviceNotAvailableException {}
}
