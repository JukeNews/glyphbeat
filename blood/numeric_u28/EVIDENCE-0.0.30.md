# Detached unsigned numerical codec: native Blood 0.0.30 evidence

This is a newly developed, optional **generic unsigned 28-bit numerical
codec** research canary. It is not an existing Glyphbeat component migration,
media-format qualification, browser integration or end-user release.
This ledger supersedes the earlier three-host evidence note.

The base application commit was `e2a1d7259f998859a89c61570007585e80c70ee4`.
The initial detached macOS candidate added the pure scalar component and its
independently pinned numerical corpus; the subsequent Windows, Linux ARM64
and Linux x86_64 candidates added only platform-specific verification files. The actual
component, its test source and the fixture/oracle were unchanged across the
four successful runs.

## Executed native qualification

| Actual native host | Exact tested commit | CI result | Compiler build / standard-store vintage |
| --- | --- | --- | --- |
| macOS ARM64 (not translated) | `337031f97942568a266e76550bfe7fc47d044ae4` | [53100108583](https://github.com/JukeNews/glyphbeat/actions/runs/53100108583) | `76630ce8` / `0a10e4f8` |
| Windows x64 | `720598ceeaeacf5f208937cfa36cec4e4fb8249b` | [53100563675](https://github.com/JukeNews/glyphbeat/actions/runs/53100563675) | `29ac5249` / `0a10e4f8` |
| Linux ARM64 | `66050878a11bef60beaee4257a7fa883d5385543` | [53100934441](https://github.com/JukeNews/glyphbeat/actions/runs/53100934441) | `a0f93d20` / `0a10e4f8` |
| Linux x86_64 | `ba938fd07166510d5ca065eacd6a9ae834a69572` | [53102138282](https://github.com/JukeNews/glyphbeat/actions/runs/53102138282) | `b47e811c` / `0a10e4f8` |

Each job executed and passed all four suites in each of VM/dev, native/dev and
native/release, with zero failures, skips or refusals. Each also completed
1,075 actual native scalar ABI calls: 528 unique pure numerical values
(pack and unpack, 1,056 calls) and 19 semantic rejections of malformed or
out-of-range inputs. Eight host-type rejections and four independent receipt
negative controls passed per run. A calling thread registered/unregistered,
the generated interface was checked and both trap-query functions were
checked after every native call. Windows independently observed the actual
native caller and resolved loaded DLL identity; Linux checked native ELF
caller and library architecture and the actual loaded exports.

All four produced the **same** independently pinned numerical corpus SHA-256:

`19e8a5ae29c34696423d9da59574ee4ab3e1fe7dd6fe699f45d806ab0e38185f`

All four generated the **same** public C header SHA-256:

`7c464e5b015dee952fcca34b963cfd974a719683f8ee9afe8823fdfdf0a2b4eb`

## Exact toolchain and product identities

| Host | Official archive SHA-256 | Matched standard-store SHA-256 | Actual linked library SHA-256 |
| --- | --- | --- | --- |
| macOS ARM64 | `302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed` | `200a672d7c351b09bdfee10c856b131f05e7f9937d4a1aa6e0e0f8a2844b9024` | `fcafd49be7952ac2798b9aa5de400f863b7944d4f385dfb99c25adddf59524a3` |
| Windows x64 | `cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec` | `d38ca5365b9f53000c72fba54d249bae3fe527cb021a64beb2f229758f86518e` | `14afcb59b0dc36095fadfca4e3abda7cc834754e78f646c431bd0c2009ee49ce` |
| Linux ARM64 | `db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387` | `07907a13f59d6c757905e263680cfd702aa2190943c924c059077da155757414` | `7fd6502b7c914fb17afd0cc4de569a454d556596e19ce61a9577b69dd0c865ec` |
| Linux x86_64 | `634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab` | `15566757746fd75ac8c4f19610eb5ddc523a4fc22cdfca8f5a33debdecf73364` | `d78a62f9e103637b87da253b88b95ca41922c5df7bf3c2984be4887f6863041c` |

The official compiler and matching standard store were authenticated
independently per host, with store contents and relevant proof timestamps
rechecked after native execution. The Windows compiler signatures also
passed native trust verification. Differing linked library hashes are expected
for different platform ABIs; matching fixture and generated-header
digests do not mean the platform binaries are interchangeable.

The successful CI logs are the retained receipts. No compiler, linked
library or executable was uploaded/distributed. No application source or
media data was opened, and no music, encoded media, patch, package, installer,
release or site update was created. This does not establish application
integration, Windows ARM64 qualification, performance,
end-user functionality or installation readiness.
