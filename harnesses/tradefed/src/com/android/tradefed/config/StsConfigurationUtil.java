package com.android.tradefed.config;

import com.android.tradefed.config.ConfigurationDef.OptionDef;
import com.android.tradefed.log.LogUtil.CLog;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Utility to interact with Configurations.
 */
public class StsConfigurationUtil {

  /**
   * Extracts specific {@link Option}s from configuration files.
   */
  public static Map<String, Set<String>> extractOptionsFromConfiguration(String configName, Set<String> optionNames) {
    try {
      Map<String, Set<String>> options = new HashMap<>();
      for (String optionName : optionNames) {
        options.put(optionName, new HashSet<>());
      }
      ConfigurationFactory configFactory = (ConfigurationFactory) ConfigurationFactory.getInstance();
      ConfigurationDef configDef = configFactory.getConfigurationDef(configName, false, null);
      for(OptionDef option : configDef.getOptionList()) {
        if (optionNames.contains(option.name)) {
          options.get(option.name).add(option.value);
        }
      }
      return options;
    } catch (ConfigurationException e) {
      CLog.e(e);
      return Collections.emptyMap();
    }
  }
}
