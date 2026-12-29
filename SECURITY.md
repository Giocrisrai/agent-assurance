# Security policy

## Reporting a vulnerability

Please do not open a public issue. Write to **contact@giocrisrai.com** with the affected version or
commit, the steps to reproduce it and the impact you observed. Use test data only: never include
real credentials or personal data.

This is maintained by one person, so there is no guaranteed response time. You will be credited in
the fix unless you prefer otherwise.

## Supported versions

Only the latest version on `main` receives fixes.

## Scope

In scope: anything that lets a scanned endpoint attack the person running the scan (for example,
through the report), leaks a credential passed with `--header-env`, or makes a probe do more than
it documents.

Findings in a third-party system that you scanned with this tool belong to the owner of that
system, not here.
