# Read-only startup

Confirm the assignment, role, expected commit and approved tools tree from the owner.
Check the selected environment and current applied policy. Expect a private environment,
only this repository, disabled public egress, no credentials, VPN, outbound identities,
SSH or previews. Report unavailable observations without claiming enforcement.

Before executing any repository code, follow the external approval check in the setup
instructions. Use the trusted tools tree pin from the editor. Stop if it is missing,
the checked-out tools differ, or the assignment requires a different commit.
For a fresh-task validation follow FRESH.md and use the owner's receipt first.

Otherwise, at the repository root run:

```sh
python3.12 -I -B tools/codex-cloud/cloud.py check
```

Report the revision, working tree, interpreter, profile integrity and any limitations.
Use READY, READY_WITH_LIMITATIONS or BLOCKED. Preserve existing edits. Read relevant
project instructions within the assignment's scope. Never fetch, install, repair,
run suites, start services, print credentials or write to Git during startup.
