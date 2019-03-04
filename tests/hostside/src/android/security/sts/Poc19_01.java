package android.security.sts;

import android.platform.test.annotations.RootPermissionTest;

import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;

import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc19_01 extends SecurityTestCase {
    /**
     * b/62540032
     */
    @RootPermissionTest(minPatchLevel = "2019-01")
    @Test
    public void testPocCVE_2018_6241() throws Exception {
        enableAdbRoot(getDevice());
        AdbUtils.runCommandLine("logcat -c", getDevice());
        AdbUtils.runPoc("CVE-2018-6241", getDevice(), 30);
        String logcat = AdbUtils.runCommandLine("logcat -d", getDevice());
        assertNotMatchesMultiLine("Fatal signal 11.*>>> /system/bin/mediaserver <<<", logcat);
    }
}
