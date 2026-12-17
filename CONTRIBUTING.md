# Contributing to AILogMon

Thanks for helping make AI agents safer to run. This page covers the licensing rules for contributions. Read it before you open a pull request.

## Licensing of contributions

AILogMon is licensed under the **Business Source License 1.1** ([LICENSE](LICENSE)). Production use needs a commercial licence ([COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)), and each version converts to the **Apache License 2.0** four years after release.

This model only works if the copyright holder can license every line of code under all of those terms. So:

1. **You must sign the [Contributor Licence Agreement](CLA.md)** before we can merge your pull request. You keep the copyright in your work. You grant the project the right to distribute your contribution under the BSL, under commercial terms and later under Apache 2.0.
2. **Sign off your commits** with `git commit -s`. This adds a `Signed-off-by:` line certifying the [Developer Certificate of Origin](https://developercertificate.org/), which confirms you have the right to submit the code.
3. **Only submit code you wrote yourself**, or code under a licence compatible with proprietary distribution (for example MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0 or ISC). Do not copy code from GPL, AGPL, LGPL, SSPL, BSL or other copyleft or source-available projects into AILogMon. Name any third-party code and its licence in your pull request.
4. **If you are employed**, make sure your employer allows you to contribute, or ask your employer to sign the CLA as an organisation.

## SPDX headers

Every source file starts with an SPDX header, using the comment style of the language:

```
// SPDX-FileCopyrightText: 2026 [LICENSOR LEGAL NAME] and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1
```

Add this header to every new file you create. Do not remove or change existing headers.

## Reporting security issues

Do not open a public issue for a vulnerability. Use GitHub's private vulnerability reporting on this repository, or email **security@ailogmon.example** <!-- TODO(PD): replace with the real contact -->.
