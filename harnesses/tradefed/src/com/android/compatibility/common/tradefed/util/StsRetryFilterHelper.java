/*
 * Copyright (C) 2018 The Android Open Source Project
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

package com.android.compatibility.common.tradefed.util;

import com.android.compatibility.common.tradefed.build.CompatibilityBuildHelper;
import com.android.compatibility.common.util.IInvocationResult;
import com.android.tradefed.config.Option;
import com.android.tradefed.config.StsConfigurationUtil;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Helper class to populate the include and exclude filters.
 *
 * STS specifies filters within it's configuration files via 'compatibility:include-filter'
 * and 'compatibility:exclude-filter' {@link Option} attributes. This helper class ensures that
 * these filters are added to the retry attempts as well. The default implementation of retries
 * doesn't parse the original configuration. This implies that the include and exclude filters
 * specified within configuration files aren't applied to retries by default. This custom helper
 * is an attempt to remedy that.
 */
public class StsRetryFilterHelper extends RetryFilterHelper {
  private static final String INCLUDE_FILTER = "compatibility:include-filter";
  private static final String EXCLUDE_FILTER = "compatibility:exclude-filter";
  private static final String PLAN_STS_RETRY = "sts-retry";

  public StsRetryFilterHelper(CompatibilityBuildHelper build, int sessionId, String subPlan,
      Set<String> includeFilters, Set<String> excludeFilters, String abiName,
      String moduleName, String testName, RetryType retryType) {
    super(build, sessionId, subPlan, includeFilters, excludeFilters, abiName, moduleName,
        testName, retryType);
    IInvocationResult result = getResult();
    String testPlan = result.getTestPlan();

    // If this is a "retry-of-a-retry" extract the plan name from the "command line arguments"
    // field within the results file. The command line args are copied over from the previous
    // invocation. The first word within the "command line args" string is the plan name.
    if (PLAN_STS_RETRY.equals(testPlan)) {
      String[] split = result.getCommandLineArgs().split("\\s+");
      testPlan = split[0];
    }

    Map<String, Set<String>> options = StsConfigurationUtil.extractOptionsFromConfiguration(testPlan,
        new HashSet<>(Arrays.asList(INCLUDE_FILTER, EXCLUDE_FILTER)));
    for (String optionKey : options.keySet()) {
      if (INCLUDE_FILTER.equals(optionKey)) {
        mIncludeFilters.addAll(options.get(optionKey));
      } else if (EXCLUDE_FILTER.equals(optionKey)) {
        mExcludeFilters.addAll(options.get(optionKey));
      }
    }
  }

}