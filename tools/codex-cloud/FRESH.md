# Fresh task validation template

Supply the approved commit and the receipt recorded outside the setup machine.
Use a **new** task in the private published environment. Replace both placeholders
before sending. Do not bring a previous task's files or wheel cache.

> Verify restoration of codex-voalack at APPROVED_COMMIT. Confirm the selected
> environment, published version and applied controls. Require disabled public
> egress, only steliosx/voalack with restricted Git, no credentials, outbound
> identities, VPN, SSH or preview ports. Report unavailable fields as unverified.
> Stop on a mismatch. Before running repository code verify the approved HEAD,
> clean checkout and independently pinned tools tree per the setup instructions.
> No fetch, repair, provisioning, external systems or Git writes. Run the following
> from the repository root with the owner-supplied receipt. Stop on any failure.
> Only after the first command succeeds are the three disposable offline suites
> authorized. Leave the restored profile and repository unchanged.

```sh
python3.12 -I -B tools/codex-cloud/cloud.py check --receipt SETUP_RECEIPT &&
python3.12 -I -B tools/codex-cloud/cloud.py test --receipt SETUP_RECEIPT --evidence ../voalack-results
```

> Report restoration separately from tests. Require CPython 3.12.14, ten matching
> distributions and cached wheels, core 48, envelope 87, mocked launcher 54,
> no skips, matching reference wheel digests and unchanged state. Include exit
> statuses and private evidence paths. No other tests, publication or approval.
