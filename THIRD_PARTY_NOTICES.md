# Third-Party Open-Source Notices

AI Watchdogs India (`aiwatchdogs.in`) is released under the [MIT License](./LICENSE).
This repository and its compiled binaries, web bundle, and container images incorporate
third-party open-source software and font assets listed below.

---

## Summary

| Ecosystem | Locked Packages | Primary Licenses | Source of Truth |
|---|---:|---|---|
| **Rust (`Cargo.lock`)** | 399 external crates (+ 6 workspace crates) | MIT, Apache-2.0, MPL-2.0, ISC, BSD-3-Clause, Unicode-3.0, CDLA-Permissive-2.0, Zlib | [`Cargo.lock`](./Cargo.lock) |
| **Web / npm (`web/package-lock.json`)** | 78 packages (3 direct runtime, 6 direct dev) | MIT, MPL-2.0, Apache-2.0, ISC, BSD-3-Clause | [`web/package-lock.json`](./web/package-lock.json) |
| **Bundled Web Fonts (`web/public/fonts/`)** | 3 `.woff2` font files | SIL Open Font License 1.1 (`OFL-1.1`) | [`web/public/fonts/OFL.txt`](./web/public/fonts/OFL.txt) |

---

## 1. Bundled Fonts (SIL Open Font License 1.1)

The web dashboard bundles Geist font files in `web/public/fonts/` (and distributes them in `web/dist/fonts/` along with `OFL.txt`):

- `web/public/fonts/GeistMono-Variable.woff2`
- `web/public/fonts/GeistSans-Variable.woff2`
- `web/public/fonts/GeistSerifVF.woff2`

Copyright (c) 2023 Vercel, in collaboration with basement.studio — licensed under **SIL Open Font License, Version 1.1**.
Full license text is shipped verbatim in [`web/public/fonts/OFL.txt`](./web/public/fonts/OFL.txt):

<details>
<summary>SIL Open Font License Version 1.1 (full text)</summary>

```text
Copyright (c) 2023 Vercel, in collaboration with basement.studio

This Font Software is licensed under the SIL Open Font License, Version 1.1.
This license is copied below, and is also available with a FAQ at:
http://scripts.sil.org/OFL

-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION AND CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.
```

</details>

---

## 2. Rust Dependencies (`Cargo.lock` — 399 External Crates)

### License Distribution

| License Expression | Crate Count |
|---|---:|
| `MIT OR Apache-2.0` | 222 |
| `MIT` | 64 |
| `Apache-2.0 OR MIT` | 31 |
| `Unicode-3.0` | 18 |
| `MIT/Apache-2.0` | 15 |
| `MPL-2.0` | 5 |
| `ISC` | 4 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 3 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 3 |
| `BSD-3-Clause` | 3 |
| `Unlicense OR MIT` | 3 |
| `Apache-2.0` | 2 |
| `Apache-2.0 OR BSL-1.0 OR MIT` | 2 |
| `Apache-2.0 OR ISC OR MIT` | 2 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 |
| `CDLA-Permissive-2.0` | 2 |
| `MIT AND BSD-3-Clause` | 2 |
| `Unlicense/MIT` | 2 |
| `Zlib` | 2 |
| `(Apache-2.0 OR MIT) AND BSD-3-Clause` | 1 |
| `0BSD OR MIT OR Apache-2.0` | 1 |
| `Apache-2.0 / MIT` | 1 |
| `Apache-2.0 AND ISC` | 1 |
| `Apache-2.0 OR BSL-1.0` | 1 |
| `Apache-2.0/MIT` | 1 |
| `BSD-3-Clause/MIT` | 1 |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 1 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 1 |
| `MIT OR Apache-2.0 OR Zlib` | 1 |
| `MIT OR Zlib OR Apache-2.0` | 1 |
| `Zlib OR Apache-2.0 OR MIT` | 1 |

### Notable Weak-Copyleft (`MPL-2.0`) Crates

Per MPL-2.0 Section 3.2, source code for these unmodified upstream crates is available from their respective upstream repositories:

- `cssparser` `0.38.0` (`MPL-2.0`) — https://github.com/servo/rust-cssparser
- `cssparser-macros` `0.7.1` (`MPL-2.0`) — https://github.com/servo/rust-cssparser
- `dtoa-short` `0.3.5` (`MPL-2.0`) — https://github.com/upsuper/dtoa-short
- `option-ext` `0.2.0` (`MPL-2.0`) — https://github.com/soc/option-ext.git
- `selectors` `0.41.0` (`MPL-2.0`) — https://github.com/servo/stylo

### Complete External Rust Crate Inventory

| Crate | Version | License | Upstream |
|---|---|---|---|
| `adler2` | `2.0.1` | `0BSD OR MIT OR Apache-2.0` | https://github.com/oyvindln/adler2 |
| `aead` | `0.5.2` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `aes` | `0.8.4` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `aes` | `0.9.4` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `aes-gcm` | `0.10.3` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/AEADs |
| `ahash` | `0.8.15` | `MIT OR Apache-2.0` | https://github.com/tkaitchuck/ahash |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | https://github.com/BurntSushi/aho-corasick |
| `alloc-no-stdlib` | `2.0.4` | `BSD-3-Clause` | https://github.com/dropbox/rust-alloc-no-stdlib |
| `alloc-stdlib` | `0.2.4` | `BSD-3-Clause` | https://github.com/dropbox/rust-alloc-no-stdlib |
| `allocator-api2` | `0.2.22` | `MIT OR Apache-2.0` | https://github.com/zakarumych/allocator-api2 |
| `android_system_properties` | `0.1.6` | `MIT OR Apache-2.0` | https://github.com/nical/android_system_properties |
| `anstream` | `1.0.0` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `anstyle` | `1.0.14` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `anstyle-parse` | `1.0.0` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `anstyle-query` | `1.1.5` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `anstyle-wincon` | `3.0.11` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `anyhow` | `1.0.105` | `MIT OR Apache-2.0` | https://github.com/dtolnay/anyhow |
| `async-compression` | `0.4.54` | `MIT OR Apache-2.0` | https://github.com/Nullus157/async-compression |
| `async-trait` | `0.1.92` | `MIT OR Apache-2.0` | https://github.com/dtolnay/async-trait |
| `atoi` | `2.0.0` | `MIT` | https://github.com/pacman82/atoi-rs |
| `atomic-waker` | `1.1.2` | `Apache-2.0 OR MIT` | https://github.com/smol-rs/atomic-waker |
| `autocfg` | `1.5.1` | `Apache-2.0 OR MIT` | https://github.com/cuviper/autocfg |
| `axum` | `0.7.9` | `MIT` | https://github.com/tokio-rs/axum |
| `axum` | `0.8.9` | `MIT` | https://github.com/tokio-rs/axum |
| `axum-core` | `0.4.5` | `MIT` | https://github.com/tokio-rs/axum |
| `axum-core` | `0.5.6` | `MIT` | https://github.com/tokio-rs/axum |
| `base64` | `0.22.1` | `MIT OR Apache-2.0` | https://github.com/marshallpierce/rust-base64 |
| `base64` | `0.23.1` | `MIT OR Apache-2.0` | https://github.com/marshallpierce/rust-base64 |
| `base64ct` | `1.8.3` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | https://github.com/bitflags/bitflags |
| `block-buffer` | `0.10.4` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `block-buffer` | `0.12.1` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `block-padding` | `0.4.2` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `brotli-decompressor` | `5.0.3` | `BSD-3-Clause/MIT` | https://github.com/dropbox/rust-brotli-decompressor |
| `bumpalo` | `3.20.4` | `MIT OR Apache-2.0` | https://github.com/fitzgen/bumpalo |
| `byteorder` | `1.5.1` | `Unlicense OR MIT` | https://github.com/BurntSushi/byteorder |
| `bytes` | `1.12.2` | `MIT` | https://github.com/tokio-rs/bytes |
| `cbc` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/block-modes |
| `cc` | `1.12.0` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cc-rs |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cfg-if |
| `cfg_aliases` | `0.2.2` | `MIT` | https://github.com/katharostech/cfg_aliases |
| `chacha20` | `0.10.2` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/stream-ciphers |
| `chrono` | `0.4.45` | `MIT OR Apache-2.0` | https://github.com/chronotope/chrono |
| `cipher` | `0.4.4` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `cipher` | `0.5.2` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | https://github.com/clap-rs/clap |
| `clap_builder` | `4.6.10` | `MIT OR Apache-2.0` | https://github.com/clap-rs/clap |
| `clap_derive` | `4.6.9` | `MIT OR Apache-2.0` | https://github.com/clap-rs/clap |
| `clap_lex` | `1.1.2` | `MIT OR Apache-2.0` | https://github.com/clap-rs/clap |
| `cmov` | `0.5.4` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils |
| `colorchoice` | `1.0.5` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `compression-codecs` | `0.4.49` | `MIT OR Apache-2.0` | https://github.com/Nullus157/async-compression |
| `compression-core` | `0.4.34` | `MIT OR Apache-2.0` | https://github.com/Nullus157/async-compression |
| `const-oid` | `0.10.3` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats |
| `const-oid` | `0.9.6` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats/tree/master/const-oid |
| `constant_time_eq` | `0.6.2` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | https://codeberg.org/cesarb/constant_time_eq |
| `core-foundation-sys` | `0.8.7` | `MIT OR Apache-2.0` | https://github.com/servo/core-foundation-rs |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | https://github.com/thomcc/core_detect |
| `cpubits` | `0.1.1` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `cpufeatures` | `0.2.17` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `cpufeatures` | `0.3.1` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `crc` | `3.4.0` | `MIT OR Apache-2.0` | https://github.com/mrhooray/crc-rs.git |
| `crc-catalog` | `2.5.0` | `MIT OR Apache-2.0` | https://github.com/akhilles/crc-catalog.git |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | https://github.com/srijs/rust-crc32fast |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-queue` | `0.3.14` | `MIT OR Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crowdsourcecompute` | `2.0.0` | `MIT` | https://github.com/aiwatchdogsindia/crowdsourcecompute |
| `crypto-common` | `0.1.7` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `crypto-common` | `0.2.2` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `cssparser` | `0.38.0` | `MPL-2.0` | https://github.com/servo/rust-cssparser |
| `cssparser-macros` | `0.7.1` | `MPL-2.0` | https://github.com/servo/rust-cssparser |
| `csv` | `1.4.0` | `Unlicense/MIT` | https://github.com/BurntSushi/rust-csv |
| `csv-core` | `0.1.13` | `Unlicense/MIT` | https://github.com/BurntSushi/rust-csv |
| `ctr` | `0.9.2` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/block-modes |
| `ctutils` | `0.4.8` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils |
| `der` | `0.7.10` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats/tree/master/der |
| `derive_more` | `2.1.1` | `MIT` | https://github.com/JelteF/derive_more |
| `derive_more-impl` | `2.1.1` | `MIT` | https://github.com/JelteF/derive_more |
| `digest` | `0.10.7` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `digest` | `0.11.3` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `dirs` | `7.0.0` | `MIT OR Apache-2.0` | https://codeberg.org/dirs/dirs-rs |
| `dirs-sys` | `0.5.0` | `MIT OR Apache-2.0` | https://github.com/dirs-dev/dirs-sys-rs |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | https://github.com/yaahc/displaydoc |
| `dotenvy` | `0.15.7` | `MIT` | https://github.com/allan2/dotenvy |
| `dtoa` | `1.0.11` | `MIT OR Apache-2.0` | https://github.com/dtolnay/dtoa |
| `dtoa-short` | `0.3.5` | `MPL-2.0` | https://github.com/upsuper/dtoa-short |
| `ecb` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/block-modes |
| `ego-tree` | `0.11.1` | `ISC` | https://github.com/rust-scraper/ego-tree |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | https://github.com/rayon-rs/either |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | https://github.com/hsivonen/encoding_rs |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/equivalent |
| `errno` | `0.3.15` | `MIT OR Apache-2.0` | https://github.com/lambda-fairy/rust-errno |
| `etcetera` | `0.8.0` | `MIT OR Apache-2.0` | https://github.com/lunacookies/etcetera |
| `event-listener` | `5.4.2` | `Apache-2.0 OR MIT` | https://github.com/smol-rs/event-listener |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | https://github.com/sfackler/rust-fallible-iterator |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | https://github.com/sfackler/fallible-streaming-iterator |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | https://github.com/smol-rs/fastrand |
| `filetime` | `0.2.30` | `MIT/Apache-2.0` | https://github.com/alexcrichton/filetime |
| `find-msvc-tools` | `0.1.16` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cc-rs |
| `flate2` | `1.1.11` | `MIT OR Apache-2.0` | https://github.com/rust-lang/flate2-rs |
| `flume` | `0.11.1` | `Apache-2.0/MIT` | https://github.com/zesterer/flume |
| `fnv` | `1.0.7` | `Apache-2.0 / MIT` | https://github.com/servo/rust-fnv |
| `foldhash` | `0.1.5` | `Zlib` | https://github.com/orlp/foldhash |
| `form_urlencoded` | `1.2.3` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url |
| `fs2` | `0.4.3` | `MIT/Apache-2.0` | https://github.com/danburkert/fs2-rs |
| `futures-channel` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-core` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-executor` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-intrusive` | `0.5.0` | `MIT OR Apache-2.0` | https://github.com/Matthias247/futures-intrusive |
| `futures-io` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-macro` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-sink` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-task` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-util` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `generic-array` | `0.14.7` | `MIT` | https://github.com/fizyk20/generic-array.git |
| `getopts` | `0.2.24` | `MIT OR Apache-2.0` | https://github.com/rust-lang/getopts |
| `getrandom` | `0.2.17` | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom |
| `getrandom` | `0.4.3` | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom |
| `ghash` | `0.5.1` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/universal-hashes |
| `h2` | `0.4.21` | `MIT` | https://github.com/hyperium/h2 |
| `hashbrown` | `0.14.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.15.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashlink` | `0.10.0` | `MIT OR Apache-2.0` | https://github.com/kyren/hashlink |
| `hashlink` | `0.9.1` | `MIT OR Apache-2.0` | https://github.com/kyren/hashlink |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | https://github.com/withoutboats/heck |
| `hex` | `0.4.3` | `MIT OR Apache-2.0` | https://github.com/KokaKiwi/rust-hex |
| `hkdf` | `0.12.4` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/KDFs/ |
| `hkdf` | `0.13.0` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/KDFs/ |
| `hmac` | `0.12.1` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/MACs |
| `hmac` | `0.13.0` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/MACs |
| `home` | `0.5.12` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cargo |
| `html5ever` | `0.40.1` | `MIT OR Apache-2.0` | https://github.com/servo/html5ever |
| `http` | `1.6.0` | `MIT OR Apache-2.0` | https://github.com/hyperium/http |
| `http-body` | `1.1.0` | `MIT` | https://github.com/hyperium/http-body |
| `http-body-util` | `0.1.5` | `MIT` | https://github.com/hyperium/http-body |
| `http-range-header` | `0.4.2` | `MIT` | https://github.com/MarcusGrass/parse-range-headers |
| `httparse` | `1.10.1` | `MIT OR Apache-2.0` | https://github.com/seanmonstar/httparse |
| `httpdate` | `1.0.3` | `MIT OR Apache-2.0` | https://github.com/pyfisch/httpdate |
| `hybrid-array` | `0.4.15` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hybrid-array |
| `hyper` | `1.13.0` | `MIT` | https://github.com/hyperium/hyper |
| `hyper-rustls` | `0.27.10` | `Apache-2.0 OR ISC OR MIT` | https://github.com/rustls/hyper-rustls |
| `hyper-util` | `0.1.21` | `MIT` | https://github.com/hyperium/hyper-util |
| `iana-time-zone` | `0.1.65` | `MIT OR Apache-2.0` | https://github.com/strawlab/iana-time-zone |
| `iana-time-zone-haiku` | `0.1.2` | `MIT OR Apache-2.0` | https://github.com/strawlab/iana-time-zone |
| `icu_collections` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_locale_core` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_normalizer` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_normalizer_data` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_properties` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_properties_data` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_provider` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `idna` | `1.1.0` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url/ |
| `idna_adapter` | `1.2.2` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/idna_adapter |
| `indexmap` | `2.14.2` | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/indexmap |
| `inout` | `0.1.4` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `inout` | `0.2.6` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `ipnet` | `2.12.3` | `MIT OR Apache-2.0` | https://github.com/krisprice/ipnet |
| `is_terminal_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | https://github.com/polyfill-rs/is_terminal_polyfill |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | https://github.com/dtolnay/itoa |
| `js-sys` | `0.3.107` | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys |
| `lazy_static` | `1.5.1` | `MIT OR Apache-2.0` | https://github.com/rust-lang-nursery/lazy-static.rs |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | https://github.com/rust-lang/libc |
| `libm` | `0.2.16` | `MIT` | https://github.com/rust-lang/compiler-builtins |
| `libredox` | `0.1.25` | `MIT` | https://gitlab.redox-os.org/redox-os/libredox.git |
| `libsqlite3-sys` | `0.30.1` | `MIT` | https://github.com/rusqlite/rusqlite |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | https://github.com/sunfishcode/linux-raw-sys |
| `litemap` | `0.8.3` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `lock_api` | `0.4.14` | `MIT OR Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | https://github.com/rust-lang/log |
| `lopdf` | `0.47.0` | `MIT` | https://github.com/J-F-Liu/lopdf.git |
| `lru-slab` | `0.1.3` | `MIT OR Apache-2.0 OR Zlib` | https://github.com/Ralith/lru-slab |
| `markup5ever` | `0.40.0` | `MIT OR Apache-2.0` | https://github.com/servo/html5ever |
| `matchers` | `0.2.0` | `MIT` | https://github.com/hawkw/matchers |
| `matchit` | `0.7.3` | `MIT AND BSD-3-Clause` | https://github.com/ibraheemdev/matchit |
| `matchit` | `0.8.4` | `MIT AND BSD-3-Clause` | https://github.com/ibraheemdev/matchit |
| `md-5` | `0.10.6` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `md-5` | `0.11.0` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `memchr` | `2.8.3` | `Unlicense OR MIT` | https://github.com/BurntSushi/memchr |
| `mime` | `0.3.18` | `MIT OR Apache-2.0` | https://github.com/hyperium/mime |
| `mime_guess` | `2.0.5` | `MIT` | https://github.com/abonander/mime_guess |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| `mio` | `1.2.5` | `MIT` | https://github.com/tokio-rs/mio |
| `multiversion_no_op` | `1.0.0` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/multiversion_no_op |
| `new_debug_unreachable` | `1.0.6` | `MIT` | https://github.com/mbrubeck/rust-debug-unreachable |
| `nix` | `0.32.0` | `MIT` | https://github.com/nix-rust/nix |
| `nom` | `8.0.0` | `MIT` | https://github.com/rust-bakery/nom |
| `nu-ansi-term` | `0.50.3` | `MIT` | https://github.com/nushell/nu-ansi-term |
| `num-bigint-dig` | `0.8.6` | `MIT/Apache-2.0` | https://github.com/dignifiedquire/num-bigint |
| `num-integer` | `0.1.47` | `MIT OR Apache-2.0` | https://github.com/rust-num/num-integer |
| `num-iter` | `0.1.46` | `MIT OR Apache-2.0` | https://github.com/rust-num/num-iter |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | https://github.com/rust-num/num-traits |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | https://github.com/matklad/once_cell |
| `once_cell_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | https://github.com/polyfill-rs/once_cell_polyfill |
| `opaque-debug` | `0.3.1` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `option-ext` | `0.2.0` | `MPL-2.0` | https://github.com/soc/option-ext.git |
| `parking` | `2.2.1` | `Apache-2.0 OR MIT` | https://github.com/smol-rs/parking |
| `parking_lot` | `0.12.5` | `MIT OR Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `parking_lot_core` | `0.9.12` | `MIT OR Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `pem-rfc7468` | `0.7.0` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats/tree/master/pem-rfc7468 |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url/ |
| `phf` | `0.14.0` | `MIT` | https://github.com/rust-phf/rust-phf |
| `phf_codegen` | `0.14.0` | `MIT` | https://github.com/rust-phf/rust-phf |
| `phf_generator` | `0.14.0` | `MIT` | https://github.com/rust-phf/rust-phf |
| `phf_macros` | `0.14.0` | `MIT` | https://github.com/rust-phf/rust-phf |
| `phf_shared` | `0.14.0` | `MIT` | https://github.com/rust-phf/rust-phf |
| `pin-project-lite` | `0.2.18` | `Apache-2.0 OR MIT` | https://github.com/taiki-e/pin-project-lite |
| `pkcs1` | `0.7.5` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats/tree/master/pkcs1 |
| `pkcs8` | `0.10.2` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats/tree/master/pkcs8 |
| `pkg-config` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/pkg-config-rs |
| `plain` | `0.2.3` | `MIT/Apache-2.0` | https://github.com/randomites/plain |
| `polyval` | `0.6.2` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/universal-hashes |
| `potential_utf` | `0.1.6` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `ppv-lite86` | `0.2.21` | `MIT OR Apache-2.0` | https://github.com/cryptocorrosion/cryptocorrosion |
| `precomputed-hash` | `0.1.1` | `MIT` | https://github.com/emilio/precomputed-hash |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | https://github.com/dtolnay/proc-macro2 |
| `quick-xml` | `0.41.0` | `MIT` | https://github.com/tafia/quick-xml |
| `quinn` | `0.11.12` | `MIT OR Apache-2.0` | https://github.com/quinn-rs/quinn |
| `quinn-proto` | `0.11.19` | `MIT OR Apache-2.0` | https://github.com/quinn-rs/quinn |
| `quinn-udp` | `0.5.16` | `MIT OR Apache-2.0` | https://github.com/quinn-rs/quinn |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | https://github.com/dtolnay/quote |
| `r-efi` | `6.0.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | https://github.com/r-efi/r-efi |
| `rand` | `0.10.4` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand` | `0.8.8` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand_chacha` | `0.3.1` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand_core` | `0.10.1` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand_core |
| `rand_core` | `0.6.4` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand_pcg` | `0.10.3` | `MIT OR Apache-2.0` | https://github.com/rust-random/rngs |
| `rangemap` | `1.9.0` | `MIT/Apache-2.0` | https://github.com/jeffparsons/rangemap |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | https://github.com/rayon-rs/rayon |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | https://github.com/rayon-rs/rayon |
| `redox_syscall` | `0.5.18` | `MIT` | https://gitlab.redox-os.org/redox-os/syscall |
| `redox_syscall` | `0.9.5` | `MIT` | https://gitlab.redox-os.org/redox-os/kernel |
| `redox_users` | `0.5.3` | `MIT` | https://gitlab.redox-os.org/redox-os/users |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `reqwest` | `0.12.28` | `MIT OR Apache-2.0` | https://github.com/seanmonstar/reqwest |
| `ring` | `0.17.14` | `Apache-2.0 AND ISC` | https://github.com/briansmith/ring |
| `rsa` | `0.9.10` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/RSA |
| `rusqlite` | `0.32.1` | `MIT` | https://github.com/rusqlite/rusqlite |
| `rustc-hash` | `2.1.3` | `Apache-2.0 OR MIT` | https://github.com/rust-lang/rustc-hash |
| `rustc_version` | `0.4.1` | `MIT OR Apache-2.0` | https://github.com/djc/rustc-version-rs |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | https://github.com/bytecodealliance/rustix |
| `rustls` | `0.23.47` | `Apache-2.0 OR ISC OR MIT` | https://github.com/rustls/rustls |
| `rustls-pki-types` | `1.16.0` | `MIT OR Apache-2.0` | https://github.com/rustls/pki-types |
| `rustls-webpki` | `0.103.17` | `ISC` | https://github.com/rustls/webpki |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | https://github.com/dtolnay/rustversion |
| `ryu` | `1.0.23` | `Apache-2.0 OR BSL-1.0` | https://github.com/dtolnay/ryu |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | https://github.com/bluss/scopeguard |
| `scraper` | `0.29.0` | `ISC` | https://github.com/rust-scraper/scraper |
| `selectors` | `0.41.0` | `MPL-2.0` | https://github.com/servo/stylo |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | https://github.com/dtolnay/semver |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_core` | `1.0.229` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_derive` | `1.0.229` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_json` | `1.0.154` | `MIT OR Apache-2.0` | https://github.com/serde-rs/json |
| `serde_path_to_error` | `0.1.20` | `MIT OR Apache-2.0` | https://github.com/dtolnay/path-to-error |
| `serde_urlencoded` | `0.7.1` | `MIT/Apache-2.0` | https://github.com/nox/serde_urlencoded |
| `servo_arc` | `0.5.0` | `MIT OR Apache-2.0` | https://github.com/servo/stylo |
| `sha1` | `0.10.7` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha2` | `0.11.3` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sharded-slab` | `0.1.7` | `MIT` | https://github.com/hawkw/sharded-slab |
| `shlex` | `2.0.1` | `MIT OR Apache-2.0` | https://github.com/comex/rust-shlex |
| `signal-hook-registry` | `1.4.8` | `MIT OR Apache-2.0` | https://github.com/vorner/signal-hook |
| `signature` | `2.2.0` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/traits/tree/master/signature |
| `simd-adler32` | `0.3.10` | `MIT` | https://github.com/mcountryman/simd-adler32 |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | https://github.com/rusticstuff/simdutf8 |
| `siphasher` | `1.0.4` | `MIT OR Apache-2.0` | https://github.com/jedisct1/rust-siphash |
| `slab` | `0.4.12` | `MIT` | https://github.com/tokio-rs/slab |
| `smallvec` | `1.16.6` | `MIT OR Apache-2.0` | https://github.com/smallvec/smallvec |
| `socket2` | `0.6.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/socket2 |
| `spin` | `0.9.9` | `MIT` | https://github.com/mvdnes/spin-rs.git |
| `spki` | `0.7.3` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats/tree/master/spki |
| `sqlx` | `0.8.6` | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-core` | `0.8.6` | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-macros` | `0.8.6` | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-macros-core` | `0.8.6` | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-mysql` | `0.8.6` | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-postgres` | `0.8.6` | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-sqlite` | `0.8.6` | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | https://github.com/storyyeller/stable_deref_trait |
| `string_cache` | `0.11.0` | `MIT OR Apache-2.0` | https://github.com/servo/string-cache |
| `string_cache_codegen` | `0.11.2` | `MIT OR Apache-2.0` | https://github.com/servo/string-cache |
| `stringprep` | `0.1.5` | `MIT/Apache-2.0` | https://github.com/sfackler/rust-stringprep |
| `strsim` | `0.11.1` | `MIT` | https://github.com/rapidfuzz/strsim-rs |
| `subtle` | `2.6.1` | `BSD-3-Clause` | https://github.com/dalek-cryptography/subtle |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn |
| `sync_wrapper` | `1.0.2` | `Apache-2.0` | https://github.com/Actyx/sync_wrapper |
| `synstructure` | `0.14.0` | `MIT` | https://github.com/mystor/synstructure |
| `tar` | `0.4.46` | `MIT OR Apache-2.0` | https://github.com/composefs/tar-rs |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | https://github.com/Stebalien/tempfile |
| `tendril` | `0.5.1` | `MIT OR Apache-2.0` | https://github.com/servo/html5ever |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `thread_local` | `1.1.10` | `MIT OR Apache-2.0` | https://github.com/Amanieu/thread_local-rs |
| `tinystr` | `0.8.5` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `tinyvec` | `1.13.3` | `Zlib OR Apache-2.0 OR MIT` | https://github.com/Lokathor/tinyvec |
| `tokio` | `1.54.1` | `MIT` | https://github.com/tokio-rs/tokio |
| `tokio-macros` | `2.7.2` | `MIT` | https://github.com/tokio-rs/tokio |
| `tokio-rustls` | `0.26.6` | `MIT OR Apache-2.0` | https://github.com/rustls/tokio-rustls |
| `tokio-stream` | `0.1.19` | `MIT` | https://github.com/tokio-rs/tokio |
| `tokio-util` | `0.7.20` | `MIT` | https://github.com/tokio-rs/tokio |
| `tower` | `0.5.3` | `MIT` | https://github.com/tower-rs/tower |
| `tower-http` | `0.6.11` | `MIT` | https://github.com/tower-rs/tower-http |
| `tower-layer` | `0.3.3` | `MIT` | https://github.com/tower-rs/tower |
| `tower-service` | `0.3.3` | `MIT` | https://github.com/tower-rs/tower |
| `tracing` | `0.1.44` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-attributes` | `0.1.31` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-core` | `0.1.36` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-log` | `0.2.0` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-subscriber` | `0.3.23` | `MIT` | https://github.com/tokio-rs/tracing |
| `try-lock` | `0.2.5` | `MIT` | https://github.com/seanmonstar/try-lock |
| `typed-path` | `0.13.0` | `MIT OR Apache-2.0` | https://github.com/chipsenkbeil/typed-path |
| `typenum` | `1.20.1` | `MIT OR Apache-2.0` | https://github.com/paholg/typenum |
| `unicase` | `2.10.0` | `MIT OR Apache-2.0` | https://github.com/seanmonstar/unicase |
| `unicode-bidi` | `0.3.18` | `MIT OR Apache-2.0` | https://github.com/servo/unicode-bidi |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | https://github.com/dtolnay/unicode-ident |
| `unicode-normalization` | `0.1.26` | `(MIT OR Apache-2.0) AND Unicode-3.0` | https://github.com/unicode-rs/unicode-normalization |
| `unicode-properties` | `0.1.5` | `(MIT OR Apache-2.0) AND Unicode-3.0` | https://github.com/unicode-rs/unicode-properties |
| `unicode-width` | `0.2.3` | `MIT OR Apache-2.0` | https://github.com/unicode-rs/unicode-width |
| `universal-hash` | `0.5.1` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `untrusted` | `0.9.0` | `ISC` | https://github.com/briansmith/untrusted |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url |
| `utf8_iter` | `1.1.0` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/utf8_iter |
| `utf8parse` | `0.2.2` | `Apache-2.0 OR MIT` | https://github.com/alacritty/vte |
| `utf_types` | `1.0.0` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/utf_types |
| `uuid` | `1.29.3` | `Apache-2.0 OR MIT` | https://github.com/uuid-rs/uuid |
| `valuable` | `0.1.1` | `MIT` | https://github.com/tokio-rs/valuable |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | https://github.com/mcgoo/vcpkg-rs |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | https://github.com/SergioBenitez/version_check |
| `want` | `0.3.2` | `MIT` | https://github.com/seanmonstar/want |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | https://github.com/bytecodealliance/wasi |
| `wasite` | `0.1.0` | `Apache-2.0 OR BSL-1.0 OR MIT` | https://github.com/ardaku/wasite |
| `wasm-bindgen` | `0.2.130` | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen |
| `wasm-bindgen-futures` | `0.4.80` | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/futures |
| `wasm-bindgen-macro` | `0.2.130` | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro |
| `wasm-bindgen-macro-support` | `0.2.130` | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support |
| `wasm-bindgen-shared` | `0.2.130` | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared |
| `wasm-streams` | `0.4.2` | `MIT OR Apache-2.0` | https://github.com/MattiasBuelens/wasm-streams/ |
| `web-sys` | `0.3.107` | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/web-sys |
| `web-time` | `1.1.0` | `MIT OR Apache-2.0` | https://github.com/daxpedda/web-time |
| `web_atoms` | `0.3.0` | `MIT OR Apache-2.0` | https://github.com/servo/html5ever |
| `webpki-roots` | `0.26.11` | `CDLA-Permissive-2.0` | https://github.com/rustls/webpki-roots |
| `webpki-roots` | `1.0.12` | `CDLA-Permissive-2.0` | https://github.com/rustls/webpki-roots |
| `weezl` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/image-rs/weezl |
| `whoami` | `1.6.1` | `Apache-2.0 OR BSL-1.0 OR MIT` | https://github.com/ardaku/whoami |
| `winapi` | `0.3.9` | `MIT/Apache-2.0` | https://github.com/retep998/winapi-rs |
| `winapi-i686-pc-windows-gnu` | `0.4.0` | `MIT/Apache-2.0` | https://github.com/retep998/winapi-rs |
| `winapi-x86_64-pc-windows-gnu` | `0.4.0` | `MIT/Apache-2.0` | https://github.com/retep998/winapi-rs |
| `windows-core` | `0.62.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-implement` | `0.60.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-interface` | `0.59.3` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.101.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.4.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-strings` | `0.5.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.101.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.48.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.52.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-targets` | `0.48.5` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-targets` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_aarch64_gnullvm` | `0.48.5` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_aarch64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_aarch64_msvc` | `0.48.5` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_aarch64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_i686_gnu` | `0.48.5` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_i686_gnu` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_i686_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_i686_msvc` | `0.48.5` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_i686_msvc` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnu` | `0.48.5` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnu` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnullvm` | `0.48.5` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_x86_64_msvc` | `0.48.5` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_x86_64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `writeable` | `0.6.4` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `xattr` | `1.7.0` | `MIT OR Apache-2.0` | https://github.com/Stebalien/xattr |
| `yoke` | `0.8.4` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `yoke-derive` | `0.8.4` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerocopy` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | https://github.com/google/zerocopy |
| `zerocopy-derive` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | https://github.com/google/zerocopy |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils |
| `zeroize_derive` | `1.5.0` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils |
| `zerotrie` | `0.2.5` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerovec` | `0.11.9` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerovec-derive` | `0.11.7` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zip` | `9.9.0` | `MIT` | https://github.com/zip-rs/zip2 |
| `zlib-rs` | `0.6.9` | `Zlib` | https://github.com/trifectatechfoundation/zlib-rs |
| `zmij` | `1.0.23` | `MIT` | https://github.com/dtolnay/zmij |
| `zopfli` | `0.8.4` | `Apache-2.0` | https://github.com/zopfli-rs/zopfli |

---

## 3. Web / npm Dependencies (`web/package-lock.json` — 78 Locked Packages)

### License Distribution

| License | Package Count |
|---|---:|
| `MIT` | 61 |
| `MPL-2.0` | 12 |
| `Apache-2.0` | 2 |
| `ISC` | 2 |
| `BSD-3-Clause` | 1 |

### Complete Locked npm Package Inventory

| Package | Version | License | Scope |
|---|---|---|---|
| `@esbuild/aix-ppc64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/android-arm` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/android-arm64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/android-x64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/darwin-arm64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/darwin-x64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/freebsd-arm64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/freebsd-x64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/linux-arm` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/linux-arm64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/linux-ia32` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/linux-loong64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/linux-mips64el` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/linux-ppc64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/linux-riscv64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/linux-s390x` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/linux-x64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/netbsd-arm64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/netbsd-x64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/openbsd-arm64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/openbsd-x64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/openharmony-arm64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/sunos-x64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/win32-arm64` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/win32-ia32` | `0.28.2` | `MIT` | dev (transitive) |
| `@esbuild/win32-x64` | `0.28.2` | `MIT` | dev (transitive) |
| `@oxc-project/types` | `0.160.0` | `MIT` | dev (transitive) |
| `@rolldown/binding-android-arm-eabi` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-android-arm64` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-darwin-arm64` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-darwin-x64` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-freebsd-x64` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-linux-arm-gnueabihf` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-linux-arm64-gnu` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-linux-arm64-musl` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-linux-ppc64-gnu` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-linux-s390x-gnu` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-linux-x64-gnu` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-linux-x64-musl` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-openharmony-arm64` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-wasm32-wasi` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-win32-arm64-msvc` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/binding-win32-x64-msvc` | `1.3.4` | `MIT` | dev (transitive) |
| `@rolldown/pluginutils` | `1.1.1` | `MIT` | dev (transitive) |
| `@types/react` | `19.3.3` | `MIT` | dev (direct) |
| `@types/react-dom` | `19.3.0` | `MIT` | dev (direct) |
| `@vitejs/plugin-react` | `6.3.1` | `MIT` | dev (direct) |
| `csstype` | `3.2.4` | `MIT` | runtime (transitive) |
| `detect-libc` | `2.1.2` | `Apache-2.0` | dev (transitive) |
| `esbuild` | `0.28.2` | `MIT` | dev (direct) |
| `fdir` | `6.5.0` | `MIT` | dev (transitive) |
| `fsevents` | `2.3.3` | `MIT` | dev (transitive) |
| `lightningcss` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-android-arm64` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-darwin-arm64` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-darwin-x64` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-freebsd-x64` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-linux-arm-gnueabihf` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-linux-arm64-gnu` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-linux-arm64-musl` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-linux-x64-gnu` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-linux-x64-musl` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-win32-arm64-msvc` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lightningcss-win32-x64-msvc` | `1.33.0` | `MPL-2.0` | dev (transitive) |
| `lucide-react` | `1.86.0` | `ISC` | runtime (direct) |
| `nanoid` | `3.3.20` | `MIT` | dev (transitive) |
| `napi-windows-process-start-time` | `0.1.0` | `MIT` | dev (transitive) |
| `picocolors` | `1.1.1` | `ISC` | dev (transitive) |
| `picomatch` | `4.0.7` | `MIT` | dev (transitive) |
| `postcss` | `8.5.33` | `MIT` | dev (transitive) |
| `react` | `19.3.1` | `MIT` | runtime (direct) |
| `react-dom` | `19.3.1` | `MIT` | runtime (direct) |
| `rolldown` | `1.3.4` | `MIT` | dev (transitive) |
| `scheduler` | `0.28.0` | `MIT` | runtime (transitive) |
| `source-map-js` | `1.2.4` | `BSD-3-Clause` | dev (transitive) |
| `tinyglobby` | `0.2.17` | `MIT` | dev (transitive) |
| `typescript` | `5.8.3` | `Apache-2.0` | dev (direct) |
| `vite` | `8.4.0` | `MIT` | dev (direct) |

---

## Regenerating This File

This inventory is derived directly from `cargo metadata --locked --format-version 1`,
`web/package-lock.json`, and `web/public/fonts/OFL.txt`. Regenerate it whenever `Cargo.lock`,
`web/package-lock.json`, or bundled font assets change.
