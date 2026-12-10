# Verification lock provenance

Source: [PR #34 dependency lock candidate run](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48612711392), head `d2e6c10ab0b3227cb06116b0e71c0bb3f0b4783b`.

Each Linux x86_64 CPython candidate contains 35 exact package pins and one wheel SHA-256 per pin. The source job completed a fresh hash-checked install, pip check and four tool smoke tests. The downloaded archive SHA-256 values were independently matched against the GitHub artifact metadata. Candidate rows were compared to the pip report's wheel digests, platform and direct roots. The committed files preserve the exact candidate bytes (including their original candidate header).

| Python | Artifact ID | Archive SHA-256 | Lock file SHA-256 |
| --- | --- | --- | --- |
| 3.11 | 16437535486 | 04a6583a118a1e43d031cc29658aecea0ec283230c19b7a57e5b22ea7aa72524 | d05ede6ff18a3b3abe9438b27d2c08081e215e9e3a876ab6b65fd34fd6ceba99 |
| 3.12 | 16435408910 | dcb1f756cdf53fb4ec0bec3590840626000d5649c8fa0d63b4f4c8c33fee3b5c | 6e26cd098939dc6d94548843bf61d3275649d9f85866b489d605945948032f34 |
| 3.13 | 16436706861 | a84b3067fa29482c7fb190a66b8b01277fd908f87b5830fc45b38a91cb043438 | 9d14facbeab4339d89408fb82f3c31066d098257f00e3091a955bc13d7cacc71 |

This review establishes artifact provenance and consistency, not package safety or a current vulnerability assessment. No live advisory scan was performed. The repository CI and release test installation use the committed locks; package build tooling, composite action, local default installs and other operating systems are not covered. Refresh locks through a reviewed candidate run, update this provenance record, and rerun the full test and audit matrix. Do not automatically adopt new resolver results.
