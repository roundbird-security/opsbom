# Security Policy

Please report vulnerabilities privately. Do not open a public issue.

- GitHub: use "Report a vulnerability" on the Security tab of this repository.
- Email: contact@roundbird.io

Include the affected file and version, the steps to reproduce, and the impact.

## Supported versions

Fixes are made for the latest release only. Please check that the problem is present in the files
of the latest release before reporting.

## Scope

- The scripts in this repository: the collectors (`rsbom_builder.sh`, `rsbom_builder.ps1`), the
  osquery pack and converter (`obom/`), and the posture checker and report (`posture/`).
- The release files: signatures, hashes and the public key.
- Problems in the hosted service that receives uploads (Hexamind Platform) can be reported through
  the same two channels.

## What to expect

- A first response within 14 days of the report.
- We confirm the problem with you, then fix it in a new release. Fixed problems are described in
  the notes of that release.
- Please give us time to publish the fix before you disclose the details. If you plan to publish on
  a set date, tell us in the report.
