package com.android.tradefed.targetprep;

import junit.framework.TestCase;

public class SPLLockCheckTest extends TestCase {

    private SPLLockCheck checker = new SPLLockCheck();

    public void testMatchesUserBuild() {
        assertTrue(checker.areSplEqual("2018-09-05", "9.1.0_2018-09"));
    }

    public void testMatchesKernelBuild() {
        assertTrue(checker.areSplEqual("2018-09-01", "9.1.2_2018-09"));
    }

    public void testMismatchDate() {
        assertFalse(checker.areSplEqual("2018-09-02", "1.2.3_2018-09"));
    }

    public void testMismatchMonth() {
        assertFalse(checker.areSplEqual("2018-08-05", "5.2.0_2018-09"));
    }

    public void testMatchQ() {
        assertTrue(checker.areSplEqual("2018-09-05", "Q_2018-09"));
    }
}
