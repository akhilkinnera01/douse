# Douse pilot: participant information and consent

Give this sheet to the maintainers of each project before anything is measured. Fill in the blanks, keep one signed copy each, and do not start until it is signed. The pilot follows [PROTOCOL.md](../PROTOCOL.md).

## What the pilot is

Douse is a security proxy for npm installs. It compares each new package version with an earlier one and blocks versions that gain risky capabilities, such as a new install script. The pilot asks whether a team can introduce Douse into the install, review and CI workflow it already has, use it for about three weeks, and remove it again, without disruption.

- **Project:** ______________________ (kept private; published material uses a label such as `app-a`)
- **Coordinator:** ______________________ (the person on the Douse side who receives records and answers questions)
- **Contributors taking part:** two people on the project's team. Their names are not recorded in any record or outcome.
- **Planned dates:** from __________ to __________

## What you will do

1. Install a pinned Douse release on two machines and, if you choose, in a branch of your CI.
2. Run the measurement script (`scripts/pilot/pilot.mjs`) on your project. It installs the project from fresh clones with npm alone and through Douse, with install scripts turned off, and runs none of your project's code.
3. Use Douse for daily installs for about two weeks and write one line in the triage log each time it blocks or warns.
4. Remove Douse, check that nothing is left behind, and answer a short exit interview (about 20 minutes).

You can stop at any time, for any reason, without explaining why.

## What is collected

- Records written by the measurement script: timings, request and decision counts, exit codes, counts of lockfile changes, and what is left after removal. Douse's decisions about public packages are included by name and version.
- The triage log and the CI checklist, as you fill them in.
- Your answers in the exit interview.

## What is never collected

Tokens, passwords, `.npmrc` contents, private registry addresses, private package or scope names, source code, user names, host names, home directories, IP addresses and raw logs. The script replaces these before it writes a record, and refuses to write a record in which a known secret or a home directory path survives. You read every record (`node scripts/pilot/pilot.mjs check <record>`) and decide whether to send it. Nothing is sent automatically, and the coordinator never asks for credentials or for access to your machines, repositories or CI.

## How results are published

- Results are published per project under a neutral label, as medians and ranges, in the Douse repository.
- You see the outcome text before it is published and can correct it or withdraw your project until then.
- Problems found in Douse become public issues in the Douse repository, reproduced with public packages or a test registry, never with your private packages.
- Your project is named only if you ask for it below.

## Retention

Raw records stay with you. The coordinator keeps the records you send until the outcome is published, then deletes them unless you agree below that they may be published too.

## Risks

- An install that works today may be blocked by Douse until someone reviews the package. The protocol tells you how to undo this at once (stop wrapping the install) and asks you to record it.
- Douse turns install scripts off. A project that needs them for a build step must run them separately or keep that step out of the pilot.
- In CI, the pilot changes a branch first; the default branch changes only if you agree.

## Consent

- [ ] I have read this sheet and can stop the pilot at any time.
- [ ] I have the authority to agree to this for the project.
- [ ] The project may be named in published results: yes / no
- [ ] Redacted records may be published with the outcome: yes / no

Name: ______________________ Date: __________ Signature: ______________________
