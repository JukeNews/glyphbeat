# Separate native Windows x64 numerical proof

This branch reuses the **exact unchanged** generic unsigned numerical codec,
tests and independent fixture from the successful native macOS experiment
`337031f97942568a266e76550bfe7fc47d044ae4`.
The same 528 synthetic integers, 19 semantic rejection cases, 8 host type
rejections, and 4 receipt negatives are checked through actual registered DLL
calls and both trap queries; the Windows process and loaded library identity
are independently observed. No application code or media is opened.

The archive census, stage, PE inspection and observer are byte-exact copies
of the already verified public Portkit experiment
`JukeNews/arm64-portkit@64fcf664d6c25b10796c8e8dcc4b1ec130c7aacf`.
The exact generic SDK helper is from
`JukeNews/hxh-mngi-spanish@53bfcd6f96e641113cc127c43aaacb5f6b946910`.
Their identical source license notice remains preserved in
`../toolchain/PORTKIT-SOURCE-LICENSE.txt`.

This is a detached numerical research canary only. No existing Glyphbeat
integration, media encoding, performance, app packaging, site update, or
release qualification is asserted. Only the branch-scoped free standard
Windows x64 job produces evidence; no linked binary is published.
