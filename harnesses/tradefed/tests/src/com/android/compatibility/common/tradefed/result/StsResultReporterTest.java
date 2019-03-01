package com.android.compatibility.common.tradefed.result;

import static org.junit.Assert.assertEquals;

import com.android.compatibility.common.tradefed.build.CompatibilityBuildHelper;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class StsResultReporterTest {

    private static final String PLAN_STS_RETRY = "sts-retry";
    private static final String PLAN_STS_ENGBUILD = "sts-engbuild";

    private StsResultReporter reporter = new StsResultReporter();

    @Test
    public void testEngBuild() {
        CompatibilityBuildHelper helper = setupHelper(PLAN_STS_ENGBUILD, PLAN_STS_ENGBUILD);
        assertEquals(PLAN_STS_ENGBUILD, reporter.getSuitePlan(helper));
    }

    @Test
    public void testRetry() {
        CompatibilityBuildHelper helper = setupHelper(PLAN_STS_RETRY, PLAN_STS_ENGBUILD);
        assertEquals(PLAN_STS_ENGBUILD, reporter.getSuitePlan(helper));
    }

    @Test
    public void testRetryWithMultiWordCommandLineArgs() {
        CompatibilityBuildHelper helper = setupHelper(PLAN_STS_RETRY,
                PLAN_STS_ENGBUILD + " foo bar");
        assertEquals(PLAN_STS_ENGBUILD, reporter.getSuitePlan(helper));
    }

    private CompatibilityBuildHelper setupHelper(String suitePlan, String commandLineArgs) {
        // The argument IBuildInfo doesn't contribute to the testing here. Constructing with null.
        return new CompatibilityBuildHelper(null) {
            @Override
            public String getSuitePlan() {
                return suitePlan;
            }

            @Override
            public String getCommandLineArgs() {
                return commandLineArgs;
            }
        };
    }
}
