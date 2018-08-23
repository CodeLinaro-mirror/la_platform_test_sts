package com.android.tradefed.device;

import com.android.ddmlib.IDevice;
import com.android.tradefed.log.LogUtil.CLog;

/**
 * A version of {@link IDeviceRecovery} that also handles the offline state by attempting to
 * reconnect to the device.
 */
public class OfflineRecovery extends WaitDeviceRecovery {

  private static final String LOG_TAG = "OfflineRecovery";
  private static final long ADB_TIMEOUT = 60 * 1000;

  @Override
  protected void handleDeviceNotAvailable(IDeviceStateMonitor monitor, boolean recoverTillOnline)
      throws DeviceNotAvailableException {
    String serial = monitor.getSerialNumber();
    if (monitor instanceof AndroidNativeDeviceStateMonitor) {
      IDevice device = ((AndroidNativeDeviceStateMonitor) monitor).getIDevice();
      if (device.isOffline()) {
        CLog.w("Device %s is offline, attempting reconnect", serial);
        getRunUtil().runTimedCmd(ADB_TIMEOUT, "adb", "-s", serial, "reconnect", "offline");
        if (monitor.waitForDeviceAvailable(ADB_TIMEOUT) != null) {
          return;
        }
      }
    } else {
      CLog.e(
          "OfflineRecovery cannot be used with device %s. Please correct your configuration.",
          serial);
    }
    super.handleDeviceNotAvailable(monitor, recoverTillOnline);
  }
}
