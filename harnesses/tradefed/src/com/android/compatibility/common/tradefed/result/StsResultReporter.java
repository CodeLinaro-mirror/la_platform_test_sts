/*
 * Copyright (C) 2017 The Android Open Source Project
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
package com.android.compatibility.common.tradefed.result;

import com.android.compatibility.common.tradefed.build.CompatibilityBuildHelper;
import com.android.ddmlib.Log.LogLevel;
import com.android.tradefed.log.LogUtil.CLog;

/** Override the result reporter to display the correct suite_plan in the STS report. */
public class StsResultReporter extends ResultReporter {

    private static final String PLAN_STS_RETRY = "sts-retry";

    /**
     * {@inheritDoc}
     *
     * For STS, a retry build should record the suite_plan as the original suite_plan passed in the
     * command line args.
     */
    @Override
    protected String getSuitePlan(CompatibilityBuildHelper mBuildHelper) {
        String suitePlan = mBuildHelper.getSuitePlan();
        if (PLAN_STS_RETRY.equals(suitePlan)) {
            // For a retry invocation, the suite_plan is set to "sts-retry" instead of the
            // suite_plan of the test invocation being retried.
            // The command line args are however copied over from the previous invocation. The
            // first word within the command_line_args string is the plan name.
            String[] split = mBuildHelper.getCommandLineArgs().split("\\s+", 2);
            return split[0];
        }
        return suitePlan;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    protected boolean shouldSkipReportCreation() {
        CLog.logAndDisplay(LogLevel.WARN, "Invocation failed to execute any modules or tests. Skipping report generation.");
        return mResult.getModules().isEmpty() && mResult.getNotExecuted() == 0;
    }
}