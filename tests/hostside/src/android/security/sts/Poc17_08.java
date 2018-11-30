/**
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

package android.security.sts;

import android.platform.test.annotations.RootPermissionTest;
import java.util.Scanner;


public class Poc17_08 extends SecurityTestCase {

    /**
     * b/32524214
     */
    @RootPermissionTest(minPatchLevel = "2017-08")
    public void testPocCVE_2017_0747() throws Exception {
        enableAdbRoot(getDevice());
        Scanner ps = new Scanner(
            // Android O and newer require -A, N and older don't understand it
            AdbUtils.runCommandLine("( ps -A || ps ) | grep qseecomd", getDevice()));
        while(ps.hasNext()){
            ps.next();
            int pid = ps.nextInt();
            Scanner capEff = new Scanner(AdbUtils.runCommandLine(
                "cat /proc/"+pid+"/status | grep CapEff", getDevice()));
            ps.nextLine();
            capEff.next();
            long capabilities = capEff.nextLong(16);
            assertTrue(0 == (capabilities & (1 << 21)));
        }
    }
}
