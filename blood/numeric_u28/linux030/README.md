# Separate native Linux ARM64 numerical proof

The new platform gate uses the exact unchanged detached unsigned numerical codec,
tests and independent numerical fixture previously verified on macOS ARM64
(`337031f97942568a266e76550bfe7fc47d044ae4`) and Windows x64
(`720598ceeaeacf5f208937cfa36cec4e4fb8249b`). It uses the exact official
0.0.30 Linux ARM64 archive profile and the already identical census helper from
`JukeNews/arm64-portkit@e679a7815f0d6a8bdde395b013c571408aa3b3d0`.
The original source license notice is preserved in
`../toolchain/PORTKIT-SOURCE-LICENSE.txt`.

The runner requires an actual native AArch64 Linux host and caller executable,
checks the compiler and generated ELF architecture, verifies both loaded
export symbols resolve to the freshly built shared library, and uses the
unchanged oracle and both trap queries for the 1,075 scalar calls.
No application or media data is read. No music is generated.
This is not a Glyphbeat integration, media encoding, performance, packaging,
site or release qualification.
