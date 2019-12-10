package android.security.sts;

import android.platform.test.annotations.RootPermissionTest;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

@RunWith(DeviceJUnit4ClassRunner.class)
public class Poc19_04 extends SecurityTestCase {

    /**
     * CVE-2018-11904-16
     */
    @RootPermissionTest(minPatchLevel = "2019-04")
    @Test
    public void testPocCVE_2018_11904_16() throws Exception {
        enableAdbRoot(getDevice());
        assertTrue(AdbUtils.isWifiConnected(getDevice()));
        AdbUtils.runCommandLine("dmesg -c", getDevice());
        AdbUtils.runPocNoOutput("CVE-2018-11904-16", getDevice(), 60);
        String dmesgOut = AdbUtils.runCommandLine("dmesg", getDevice());
        assertNotMatchesMultiLine(
                "CVE-2018-11904.*?SME timed out while disabling power save", dmesgOut);
    }
}
