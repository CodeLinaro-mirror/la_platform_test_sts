package com.android.tradefed.targetprep;

import com.android.compatibility.common.tradefed.targetprep.PreconditionPreparer;
import com.android.tradefed.build.IBuildInfo;
import com.android.tradefed.config.Option;
import com.android.tradefed.config.OptionClass;
import com.android.tradefed.device.DeviceNotAvailableException;
import com.android.tradefed.device.ITestDevice;
import com.android.tradefed.testtype.suite.TestSuiteInfo;
import com.google.common.annotations.VisibleForTesting;
import java.time.LocalDate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;


/**
 * A preparer that enforces SPL lock of device and sts versions
 */
@OptionClass(alias = "spl-lock-check")
public class SPLLockCheck extends PreconditionPreparer {
    private static final String SPL_PROPERTY_NAME = "ro.build.version.security_patch";
    private static final Pattern STS_VERSION_REGEX = Pattern.compile("^[a-zA-Z\\d\\.]+_([\\d]+-[\\d]+)$");

    @Option(name="throw-error",
    description = "Whether to throw an error if exclusion criteria matches")
    protected boolean mThrowError = true;

    @VisibleForTesting
    boolean areSplEqual(String deviceSPL, String stsSuiteVersion)
    {
        if (deviceSPL != null && stsSuiteVersion != null) {
            LocalDate deviceSPLDate = LocalDate.parse(deviceSPL);
            Matcher m = STS_VERSION_REGEX.matcher(stsSuiteVersion);
            if (m.find()) {
                LocalDate stsSuiteVersionDateUser = LocalDate.parse(m.group(1) + "-01");
                LocalDate stsSuiteVersionDateKernel = LocalDate.parse(m.group(1) + "-05");
                if (stsSuiteVersionDateUser.equals(deviceSPLDate) || stsSuiteVersionDateKernel.equals(deviceSPLDate)) {
                    return true;
                }
            }
        }
        return false;
    }
 
    @Override
    public void run(ITestDevice device, IBuildInfo buildInfo)
            throws TargetSetupError, BuildError, DeviceNotAvailableException {
        String deviceSPL = device.getProperty(SPL_PROPERTY_NAME);
        String stsSuiteVersion = TestSuiteInfo.getInstance().getVersion();
        if (!areSplEqual(deviceSPL, stsSuiteVersion)) {
            String errorMsg = String.format(
                    "Aborting as Device SPL [%s] has SPL \"%s\" that does not match the sts version \"%s\"",
                    device.getSerialNumber(),
                    deviceSPL,
                    stsSuiteVersion);
            if(mThrowError) {
                throw new TargetSetupError(errorMsg);
            } else {
                logWarning(errorMsg);
            }
        }
    }
}
