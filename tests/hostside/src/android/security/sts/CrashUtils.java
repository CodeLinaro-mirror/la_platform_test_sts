package android.security.sts;

import com.android.tradefed.log.LogUtil.CLog;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class CrashUtils {

    public static final long MIN_CRASH_ADDR = 32768;

    // Matches the smallest blob that has the appropriate header and footer
    private static Pattern sCrashBlobPattern =
            Pattern.compile("DEBUG\\s+:( [*]{3})+.*?DEBUG\\s+:\\s+backtrace:", Pattern.DOTALL);
    // Matches process id and name line and captures them
    private static Pattern sPidtidNamePattern =
            Pattern.compile("pid: (\\d+), tid: (\\d+), name: ([^\\s]+\\s+)*>>> (.*) <<<");
    // Matches fault address and signal type line
    private static Pattern sFaultLinePattern =
            Pattern.compile(
                    "\\w+ \\d+ \\((.*)\\), code -*\\d+ \\(.*\\), fault addr "
                            + "(?:0x(\\p{XDigit}+)|-+)");
    // Matches the abort message line if it contains CHECK_
    private static Pattern sAbortMessageCheckPattern =
            Pattern.compile("(?i)Abort message.*CHECK_.*");

    /**
     * Determines if the given input has a {@link Crash} that should
     * fail an sts test
     *
     * @param processNames list of applicable process names
     * @param checkMinAddr if the minimum fault address should be respected
     * @param input        logs to scan through
     * @return if a crash is serious enough to fail an sts test
     */
    public static boolean detectCrash(String[] processNames, boolean checkMinAddr, String input) {
        List<Crash> crashes = getAllCrashes(input);
        for (Crash crash : crashes) {
            if (!crash.signal.toLowerCase().matches("sig(segv|bus)")) {
                continue;
            }

            if (checkMinAddr) {
                if (crash.faultAddress == null || crash.faultAddress < MIN_CRASH_ADDR) {
                    continue;
                }
            }

            boolean foundProcess = false;
            for (String process : processNames) {
                if (crash.name.equals(process)) {
                    foundProcess = true;
                    break;
                }
            }

            if (!foundProcess) {
                continue;
            }

            return true;  // crash detected
        }

        return false;
    }


    /**
     * Creates a list of all crashes found within the input
     *
     * @param input logs to scan through
     * @return List of all crashes as Crash objects
     */
    public static List<Crash> getAllCrashes(String input) {
        ArrayList<Crash> crashes = new ArrayList<>();
        Matcher crashBlobFinder = sCrashBlobPattern.matcher(input);
        while (crashBlobFinder.find()) {
            String crashStr = crashBlobFinder.group(0);
            int tid = 0, pid = 0;
            Long faultAddress = null;
            String name = null, signal = null;

            Matcher pidtidNameMatcher = sPidtidNamePattern.matcher(crashStr);
            if (pidtidNameMatcher.find()) {
                String pidMatch = pidtidNameMatcher.group(1);
                String tidMatch = pidtidNameMatcher.group(2);
                try {
                    pid = Integer.parseInt(pidMatch);
                    tid = Integer.parseInt(tidMatch);
                } catch (NumberFormatException e) {
                    if (pid == 0) {
                        CLog.w("Error parsing pid : " + pidMatch);
                    } else if (tid == 0) {
                        CLog.w("Error parsing tid : " + tidMatch);
                    }
                }
                name = pidtidNameMatcher.group(3).trim();
            }

            Matcher faultLineMatcher = sFaultLinePattern.matcher(crashStr);
            if (faultLineMatcher.find()) {
                signal = faultLineMatcher.group(1);
                String faultAddrMatch = faultLineMatcher.group(2);
                if (faultAddrMatch != null) {
                    try {
                        faultAddress = Long.parseLong(faultAddrMatch, 16);
                    } catch (NumberFormatException e) {
                        CLog.w("Error parsing fault address : " + faultAddrMatch);
                    }
                }
            }
            if (!sAbortMessageCheckPattern.matcher(crashStr).find()) {
                crashes.add(new Crash(pid, tid, name, faultAddress, signal));
            }
        }

        return crashes;
    }
}
