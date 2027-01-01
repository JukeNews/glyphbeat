# Separate native Linux x86_64 numerical proof

This platform gate uses the exact detached unsigned numerical codec, tests
and independent numerical fixture previously verified on macOS ARM64,
Windows x64 and Linux ARM64. The immediate parent is the green Linux ARM64
proof `66050878a11bef60beaee4257a7fa883d5385543`.

The official Blood 0.0.30 Linux x86_64 archive census and profile are exact
copies from the already verified public Dashboard experiment
`JukeNews/Dashboard@4540e76f13e27d4af7e1774124c5b8378ee62a2e`
([previous run 53100612074](https://github.com/JukeNews/Dashboard/actions/runs/53100612074)).
The identical original source license notice remains preserved in
`../toolchain/PORTKIT-SOURCE-LICENSE.txt`.

The native x86_64 Linux gate checks caller, compiler and shared-library ELF
architecture, verifies the actual loaded exports and executes the unchanged
1,075 scalar numerical calls using the independent oracle and both trap
queries. No application or media data is opened, and no music is created.
This is not Glyphbeat integration, media encoding, performance, packaging,
site or release qualification.
