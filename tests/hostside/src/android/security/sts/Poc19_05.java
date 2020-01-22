package android.security.sts;

import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc19_05 extends SecurityTestCase {

    /**
     * CVE-2018-13919
     */
    @RootPermissionTest(minPatchLevel = "2019-05")
    @Test
    public void testPocCVE_2018_13919() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/ipa")) {
            AdbUtils.runCommandLine("dmesg -c", getDevice());
            AdbUtils.runPocNoOutput("CVE-2018-13919", getDevice(), 60);
            Thread.sleep(30_000);
            String dmesgout = AdbUtils.runCommandLine("dmesg", getDevice());
            assertNotMatchesMultiLine(
                    "CVE-2018-13919.*?[tT]ainted.*?ipa3_reset_rt.*?ipa3_ioctl", dmesgout);
        }
    }

    /**
     * CVE-2019-2323
     */
    @RootPermissionTest(minPatchLevel = "2019-05")
    @Test
    public void testPocCVE_2019_2323() throws Exception {
        enableAdbRoot(getDevice());
        if (containsDriver(getDevice(), "/dev/qseecom")) {
            AdbUtils.runPocNoOutput("CVE-2019-2323", getDevice(), 60);
            getDevice().waitForDeviceNotAvailable(60_000);
        }
    }
}
