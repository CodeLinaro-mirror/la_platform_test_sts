package com.android.compatibility.common.tradefed.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import com.android.compatibility.common.tradefed.build.CompatibilityBuildHelper;
import com.android.tradefed.util.FileUtil;
import java.io.File;
import java.util.HashSet;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class StsRetryFilterHelperTest {

  private static final String EXPECTED_RESULT_FILENAME = "test_result.xml";
  private static final String RESOURCES_DIR = "/results/retry_test/";
  private static final String DUMMY_RESULTS_FILE = RESOURCES_DIR + "test_result.xml";
  private static final String DUMMY_RETRY_RESULTS_FILE = RESOURCES_DIR + "test_result_retry.xml";

  /** The filter values are defined within /config/test_config.xml **/
  private static final String DUMMY_EXCLUDE_FILTER_1 = "Dummy Exclude Filter 1";
  private static final String DUMMY_EXCLUDE_FILTER_2 = "Dummy Exclude Filter 2";
  private static final String DUMMY_INCLUDE_FILTER_1 = "Dummy Include Filter 1";
  private static final String DUMMY_INCLUDE_FILTER_2 = "Dummy Include Filter 2";

  @Test
  public void testRetry() throws Exception {
    final File tmpDir = FileUtil.createTempDir("sts-retry-test");
    final File invDir = new File(tmpDir, "retry-test");
    invDir.mkdirs();
    FileUtil.saveResourceFile(
        getClass().getResourceAsStream(DUMMY_RESULTS_FILE), invDir, EXPECTED_RESULT_FILENAME);
    CompatibilityBuildHelper buildHelper = new CompatibilityBuildHelper(null) {
      @Override
      public File getResultsDir() {
        return tmpDir;
      }
    };

    checkRetryFilter(makeRetryFilter(buildHelper));
  }

  @Test
  public void testRetryOfRetry() throws Exception {
    final File tmpDir = FileUtil.createTempDir("sts-retry-of-retry-test");
    final File invDir = new File(tmpDir, "retry-of-retry-test");
    invDir.mkdirs();
    FileUtil.saveResourceFile(
        getClass().getResourceAsStream(DUMMY_RETRY_RESULTS_FILE), invDir, EXPECTED_RESULT_FILENAME);
    CompatibilityBuildHelper buildHelper = new CompatibilityBuildHelper(null) {
      @Override
      public File getResultsDir() {
        return tmpDir;
      }
    };

    checkRetryFilter(makeRetryFilter(buildHelper));
  }

  private StsRetryFilterHelper makeRetryFilter(final CompatibilityBuildHelper buildHelper) {
    return new StsRetryFilterHelper(buildHelper, 0, "SUB_PLAN",
        new HashSet<String>(), new HashSet<String>(), "ABI_NAME", "MODULE_NAME",
        "TEST_NAME", RetryType.FAILED);
  }

  private void checkRetryFilter(final StsRetryFilterHelper helper) {
    assertEquals(2, helper.mIncludeFilters.size());
    assertEquals(2, helper.mExcludeFilters.size());
    assertTrue(helper.mIncludeFilters.contains(DUMMY_INCLUDE_FILTER_1));
    assertTrue(helper.mIncludeFilters.contains(DUMMY_INCLUDE_FILTER_2));
    assertTrue(helper.mExcludeFilters.contains(DUMMY_EXCLUDE_FILTER_1));
    assertTrue(helper.mExcludeFilters.contains(DUMMY_EXCLUDE_FILTER_2));
  }

}
