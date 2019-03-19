# Android Security Test Suite (STS)

Security Test Suite Trade Federation (sts-tradefed) is built on top of the
Android Trade Federation test harness to test all android devices for security
patch tests that do not fall into the Compatibility Test Suite. These tests are
exclusively for fixes that are associated (or will be associated) with a CVE.

## Deciding which test plan to run

**WARNING:** The result of `run sts` **IS NOT** valid for build approval.

Check the table below to choose the STS plan(s) correctly:

Build SKU Type | sts-engbuild | sts-userbuild
:------------- | :----------- | :------------
Representative | Yes          | Yes
Variant        | No           | Yes

## Running `sts-engbuild`

1.  Make sure you have at least one `userdebug` or `eng` build device connected

2.  Launch the sts-tradefed console by running `sts-tradefed`.

    *   If you've downloaded and extracted the STS zip, the script can be found
        at `android-sts/tools/`.
    *   If you are working from the Android source tree and have run `make sts`,
        the script can be found at `out/host/linux-x86/sts/android-sts/tools/`.

3.  Execute `run sts-engbuild`.

## Running `sts-userbuild`

1.  Make sure you have at least one `user` device connected

2.  Launch the sts-tradefed console by running `sts-tradefed`.

    *   If you've downloaded and extracted the STS zip, the script can be found
        at `android-sts/tools/`.
    *   If you are working from the Android source tree and have run `make sts`,
        the script can be found at `out/host/linux-x86/sts/android-sts/tools/`.

3.  Execute `run sts-userbuild`.
