# Third-party notices — tiwizi-server

Generated from this repository's committed `package-lock.json` and the packages `npm ci` installs from it (`node third-party-notices.mjs`, kept with the publication tooling in the coordination repository). Every lockfile entry is listed, transitive dependencies included. **Tool-generated, not legal advice**: licence expressions are taken from each package's metadata and licence file; they have not been reviewed by counsel. Third-party material keeps its own licence; nothing here relicenses it.

Lockfile SHA-256: `e9b4b5d94341246a0018683f5dc0d9591084b8af2af9d6cda139612ec0217898`

- Runtime (non-development) third-party packages: 35
- Development-only third-party packages (build and test; not redistributed by this repository): 140
- Tiwizi packages from this or another Tiwizi repository: 6

## Licence summary (runtime)

| Licence                   | Packages |
| ------------------------- | -------: |
| BSD-3-Clause              |       16 |
| MIT                       |       13 |
| ISC                       |        2 |
| SEE LICENSE IN LICENSE.md |        1 |
| Apache-2.0                |        1 |
| (MIT AND Zlib)            |        1 |
| (MIT OR CC0-1.0)          |        1 |

## Runtime packages

| Package                                         | Version | Licence                   | Copyright (from licence file)                                                                                                                                                                                        | Licence file SHA-256 |
| ----------------------------------------------- | ------- | ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- |
| @digitalbazaar/bitstring                        | 3.1.0   | BSD-3-Clause              | Copyright (c) 2020, Digital Bazaar, Inc.                                                                                                                                                                             | `1beb16f4b8595716…`  |
| @digitalbazaar/credentials-context              | 3.2.0   | SEE LICENSE IN LICENSE.md | Copyright (c) 2019-2024, Digital Bazaar, Inc.                                                                                                                                                                        | `145f006adb9d622a…`  |
| @digitalbazaar/data-integrity                   | 2.5.0   | BSD-3-Clause              | Copyright (c) 2022, Digital Bazaar, Inc.                                                                                                                                                                             | `928d52e299e915dd…`  |
| @digitalbazaar/ed25519-multikey                 | 1.3.1   | BSD-3-Clause              | Copyright (c) 2022, Digital Bazaar, Inc.                                                                                                                                                                             | `928d52e299e915dd…`  |
| @digitalbazaar/eddsa-rdfc-2022-cryptosuite      | 1.3.0   | BSD-3-Clause              | Copyright (c) 2023, Digital Bazaar, Inc.                                                                                                                                                                             | `8c93db717cc2fe78…`  |
| @digitalbazaar/http-client                      | 4.4.0   | BSD-3-Clause              | Copyright (c) 2020-2026, Digital Bazaar, Inc.                                                                                                                                                                        | `6620e60fde4c888f…`  |
| @digitalbazaar/multikey-context                 | 2.0.1   | BSD-3-Clause              | Copyright (c) 2022, Digital Bazaar, Inc.                                                                                                                                                                             | `928d52e299e915dd…`  |
| @digitalbazaar/security-context                 | 1.0.1   | BSD-3-Clause              | Copyright (c) 2021, Digital Bazaar, Inc.                                                                                                                                                                             | `a03e2922a38b4889…`  |
| @digitalbazaar/vc                               | 7.3.0   | BSD-3-Clause              | Copyright (c) 2017-2021, Digital Bazaar, Inc.                                                                                                                                                                        | `4f0d287e80be4781…`  |
| @digitalbazaar/vc-bitstring-status-list         | 2.0.1   | BSD-3-Clause              | Copyright (c) 2022-2024, Digital Bazaar, Inc.                                                                                                                                                                        | `3e330a1bbf4e8a93…`  |
| @digitalbazaar/vc-bitstring-status-list-context | 1.1.0   | BSD-3-Clause              | Copyright (c) 2024, Digital Bazaar, Inc.                                                                                                                                                                             | `9945f079416db089…`  |
| @hono/node-server                               | 2.1.11  | MIT                       | Copyright (c) 2022 - present, Yusuke Wada and Hono contributors                                                                                                                                                      | `6895190430d809c4…`  |
| @noble/ed25519                                  | 1.7.5   | MIT                       | Copyright (c) 2019 Paul Miller (https://paulmillr.com)                                                                                                                                                               | `394c2e6e5552e5db…`  |
| ajv                                             | 8.20.0  | MIT                       | Copyright (c) 2015-2021 Evgeny Poberezkin                                                                                                                                                                            | `a05350a88e318e4f…`  |
| ajv-formats                                     | 3.0.1   | MIT                       | Copyright (c) 2020 Evgeny Poberezkin                                                                                                                                                                                 | `9df3bb69929a3b65…`  |
| base58-universal                                | 2.0.0   | BSD-3-Clause              | copyright header is left intact.; Copyright (c) 2019-2020, Digital Bazaar, Inc.; Copyright base-x contributors (c) 2016                                                                                              | `0210dfa3a0a18e7c…`  |
| base64url                                       | 3.0.1   | MIT                       | Copyright (c) 2013–2016 Brian J. Brennan                                                                                                                                                                             | `0745065f98b96239…`  |
| base64url-universal                             | 2.0.0   | BSD-3-Clause              | copyright header is left intact.; Copyright (c) 2015-2019, Digital Bazaar, Inc.                                                                                                                                      | `d8a948325e57734e…`  |
| canonicalize                                    | 2.1.0   | Apache-2.0                | copyright notice that is included in or attached to the work; copyright license to reproduce, prepare Derivative Works of,; (c) You must retain, in the Source form of any Derivative Works                          | `c71d239df91726fc…`  |
| fast-deep-equal                                 | 3.1.3   | MIT                       | Copyright (c) 2017 Evgeny Poberezkin                                                                                                                                                                                 | `7bf9b2de73a6b356…`  |
| fast-uri                                        | 3.1.9   | BSD-3-Clause              | Copyright (c) 2011-2021, Gary Court until https://github.com/garycourt/uri-js/commit/a1acf730b4bba3f1097c9f52e7d9d3aba8cdcaae; Copyright (c) 2021-present The Fastify team <https://github.com/fastify/fastify#team> | `b010b0dfdfdb23d7…`  |
| hono                                            | 4.13.23 | MIT                       | Copyright (c) 2021 - present, Yusuke Wada and Hono contributors                                                                                                                                                      | `a6ab98e5c77b9070…`  |
| json-schema-traverse                            | 1.0.0   | MIT                       | Copyright (c) 2017 Evgeny Poberezkin                                                                                                                                                                                 | `7bf9b2de73a6b356…`  |
| jsonld                                          | 9.0.0   | BSD-3-Clause              | copyright header is left intact.; Copyright (c) 2010, Digital Bazaar, Inc.                                                                                                                                           | `0707101bd4a2fc56…`  |
| jsonld-signatures                               | 11.6.0  | BSD-3-Clause              | Copyright (c) 2010-2018 Digital Bazaar, Inc.                                                                                                                                                                         | `22381d11338e8d84…`  |
| ky                                              | 1.14.3  | MIT                       | Copyright (c) Sindre Sorhus <sindresorhus@gmail.com> (https://sindresorhus.com)                                                                                                                                      | `5c932d88256b4ab9…`  |
| lru-cache                                       | 6.0.0   | ISC                       | Copyright (c) Isaac Z. Schlueter and Contributors; copyright notice and this permission notice appear in all copies.                                                                                                 | `4ec3d4c66cd87f5c…`  |
| pako                                            | 2.2.0   | (MIT AND Zlib)            | Copyright (C) 2014-2017 by Vitaly Puzrin and Andrei Tuputcyn                                                                                                                                                         | `a04665b3b2de56c6…`  |
| rdf-canonize                                    | 5.0.0   | BSD-3-Clause              | Copyright (c) 2016-2021, Digital Bazaar, Inc.                                                                                                                                                                        | `ce809f30d8416b87…`  |
| require-from-string                             | 2.0.2   | MIT                       | Copyright (c) Vsevolod Strukchinsky <floatdrop@gmail.com> (github.com/floatdrop)                                                                                                                                     | `6ee0feb1f6ef996f…`  |
| serialize-error                                 | 8.1.0   | MIT                       | Copyright (c) Sindre Sorhus <sindresorhus@gmail.com> (https://sindresorhus.com)                                                                                                                                      | `5c932d88256b4ab9…`  |
| setimmediate                                    | 1.0.5   | MIT                       | Copyright (c) 2012 Barnesandnoble.com, llc, Donavon West, and Domenic Denicola                                                                                                                                       | `c4b4ad3a5746f1f5…`  |
| type-fest                                       | 0.20.2  | (MIT OR CC0-1.0)          | Copyright (c) Sindre Sorhus <sindresorhus@gmail.com> (https:/sindresorhus.com)                                                                                                                                       | `64a93ffc0a06a226…`  |
| undici                                          | 6.29.2  | MIT                       | Copyright (c) Matteo Collina and Undici contributors                                                                                                                                                                 | `a6db8096b2707bc0…`  |
| yallist                                         | 4.0.0   | ISC                       | Copyright (c) Isaac Z. Schlueter and Contributors; copyright notice and this permission notice appear in all copies.                                                                                                 | `4ec3d4c66cd87f5c…`  |

## Development-only packages

| Licence                             | Packages |
| ----------------------------------- | -------: |
| MIT                                 |      108 |
| Apache-2.0                          |       13 |
| BSD-2-Clause                        |        7 |
| ISC                                 |        7 |
| BlueOak-1.0.0                       |        2 |
| BSD-3-Clause                        |        1 |
| (BSD-2-Clause OR MIT OR Apache-2.0) |        1 |
| (MIT OR CC0-1.0)                    |        1 |

<details><summary>All development-only packages</summary>

| Package                               | Version | Licence                             |
| ------------------------------------- | ------- | ----------------------------------- |
| @cacheable/memory                     | 2.2.0   | MIT                                 |
| @cacheable/utils                      | 2.5.0   | MIT                                 |
| @eslint-community/eslint-utils        | 4.10.1  | MIT                                 |
| @eslint-community/regexpp             | 4.12.4  | MIT                                 |
| @eslint/config-array                  | 0.23.7  | Apache-2.0                          |
| @eslint/config-helpers                | 0.7.0   | Apache-2.0                          |
| @eslint/core                          | 1.2.1   | Apache-2.0                          |
| @eslint/object-schema                 | 3.0.5   | Apache-2.0                          |
| @eslint/plugin-kit                    | 0.7.3   | Apache-2.0                          |
| @humanfs/core                         | 0.19.2  | Apache-2.0                          |
| @humanfs/node                         | 0.16.8  | Apache-2.0                          |
| @humanfs/types                        | 0.15.0  | Apache-2.0                          |
| @humanwhocodes/module-importer        | 1.0.1   | Apache-2.0                          |
| @humanwhocodes/retry                  | 0.4.3   | Apache-2.0                          |
| @isaacs/nonrecursive-glob-match       | 1.1.0   | BlueOak-1.0.0                       |
| @kessler/tableify                     | 1.0.2   | MIT                                 |
| @keyv/bigmap                          | 1.3.1   | MIT                                 |
| @keyv/serialize                       | 1.1.1   | MIT                                 |
| @sec-ant/readable-stream              | 0.4.1   | MIT                                 |
| @sindresorhus/is                      | 8.1.0   | MIT                                 |
| @types/esrecurse                      | 4.3.1   | MIT                                 |
| @types/estree                         | 1.0.11  | MIT                                 |
| @types/http-cache-semantics           | 4.2.0   | MIT                                 |
| @types/json-schema                    | 7.0.15  | MIT                                 |
| @types/node                           | 22.20.5 | MIT                                 |
| @typescript-eslint/eslint-plugin      | 8.74.0  | MIT                                 |
| @typescript-eslint/parser             | 8.74.0  | MIT                                 |
| @typescript-eslint/project-service    | 8.74.0  | MIT                                 |
| @typescript-eslint/scope-manager      | 8.74.0  | MIT                                 |
| @typescript-eslint/tsconfig-utils     | 8.74.0  | MIT                                 |
| @typescript-eslint/type-utils         | 8.74.0  | MIT                                 |
| @typescript-eslint/types              | 8.74.0  | MIT                                 |
| @typescript-eslint/typescript-estree  | 8.74.0  | MIT                                 |
| @typescript-eslint/utils              | 8.74.0  | MIT                                 |
| @typescript-eslint/visitor-keys       | 8.74.0  | MIT                                 |
| acorn                                 | 8.19.0  | MIT                                 |
| acorn-jsx                             | 5.3.2   | MIT                                 |
| ajv                                   | 6.15.0  | MIT                                 |
| ansi-regex                            | 6.6.0   | MIT                                 |
| ansi-styles                           | 6.2.3   | MIT                                 |
| balanced-match                        | 4.0.4   | MIT                                 |
| brace-expansion                       | 5.1.2   | MIT                                 |
| byte-counter                          | 0.1.0   | MIT                                 |
| cacheable                             | 2.5.0   | MIT                                 |
| cacheable-request                     | 13.0.19 | MIT                                 |
| change-case                           | 5.4.4   | MIT                                 |
| chunk-data                            | 0.1.0   | MIT                                 |
| cross-spawn                           | 7.1.2   | MIT                                 |
| debug                                 | 4.4.3   | MIT                                 |
| decompress-response                   | 10.0.0  | MIT                                 |
| deep-extend                           | 0.6.0   | MIT                                 |
| deep-is                               | 0.1.4   | MIT                                 |
| emoji-regex                           | 10.6.0  | MIT                                 |
| eol                                   | 0.10.0  | MIT                                 |
| escape-string-regexp                  | 4.0.0   | MIT                                 |
| eslint                                | 10.15.0 | MIT                                 |
| eslint-scope                          | 9.1.2   | BSD-2-Clause                        |
| eslint-visitor-keys                   | 3.4.3   | Apache-2.0                          |
| eslint-visitor-keys                   | 5.0.1   | Apache-2.0                          |
| espree                                | 11.2.0  | BSD-2-Clause                        |
| esquery                               | 1.7.0   | BSD-3-Clause                        |
| esrecurse                             | 4.3.0   | BSD-2-Clause                        |
| estraverse                            | 5.3.0   | BSD-2-Clause                        |
| esutils                               | 2.0.3   | BSD-2-Clause                        |
| fast-json-stable-stringify            | 2.1.0   | MIT                                 |
| fast-levenshtein                      | 2.0.6   | MIT                                 |
| fdir                                  | 6.5.0   | MIT                                 |
| file-entry-cache                      | 11.1.5  | MIT                                 |
| find-up                               | 5.0.0   | MIT                                 |
| find-up-simple                        | 1.0.1   | MIT                                 |
| flat-cache                            | 6.1.23  | MIT                                 |
| flatted                               | 3.6.1   | ISC                                 |
| get-east-asian-width                  | 1.7.0   | MIT                                 |
| get-stream                            | 9.0.1   | MIT                                 |
| glob-parent                           | 6.0.2   | ISC                                 |
| got                                   | 16.2.0  | MIT                                 |
| hashery                               | 1.5.1   | MIT                                 |
| hookified                             | 1.15.1  | MIT                                 |
| hookified                             | 2.2.0   | MIT                                 |
| http-cache-semantics                  | 4.3.0   | BSD-2-Clause                        |
| ignore                                | 7.0.17  | MIT                                 |
| ignore                                | 5.3.2   | MIT                                 |
| imurmurhash                           | 0.1.4   | MIT                                 |
| ini                                   | 7.0.0   | ISC                                 |
| ini                                   | 1.3.8   | ISC                                 |
| is-extglob                            | 2.1.1   | MIT                                 |
| is-glob                               | 4.0.3   | MIT                                 |
| is-stream                             | 4.0.1   | MIT                                 |
| isexe                                 | 2.0.0   | ISC                                 |
| json-schema-traverse                  | 0.4.1   | MIT                                 |
| json-stable-stringify-without-jsonify | 1.0.1   | MIT                                 |
| keyv                                  | 5.6.0   | MIT                                 |
| levn                                  | 0.4.1   | MIT                                 |
| license-report                        | 6.8.6   | MIT                                 |
| locate-path                           | 6.0.0   | MIT                                 |
| lowercase-keys                        | 4.0.1   | MIT                                 |
| lowercase-keys                        | 3.0.0   | MIT                                 |
| mimic-response                        | 4.0.0   | MIT                                 |
| minimatch                             | 11.0.10 | BlueOak-1.0.0                       |
| minimist                              | 1.2.8   | MIT                                 |
| ms                                    | 2.1.3   | MIT                                 |
| natural-compare                       | 1.4.0   | MIT                                 |
| normalize-url                         | 8.1.1   | MIT                                 |
| optionator                            | 0.9.4   | MIT                                 |
| p-limit                               | 3.1.0   | MIT                                 |
| p-locate                              | 5.0.0   | MIT                                 |
| path-exists                           | 4.0.0   | MIT                                 |
| path-key                              | 3.1.1   | MIT                                 |
| picomatch                             | 4.0.7   | MIT                                 |
| prelude-ls                            | 1.2.1   | MIT                                 |
| prettier                              | 3.8.1   | MIT                                 |
| punycode                              | 2.3.1   | MIT                                 |
| qified                                | 0.10.1  | MIT                                 |
| rc                                    | 1.2.8   | (BSD-2-Clause OR MIT OR Apache-2.0) |
| responselike                          | 4.0.2   | MIT                                 |
| semver                                | 7.8.6   | ISC                                 |
| shebang-command                       | 2.0.0   | MIT                                 |
| shebang-regex                         | 3.0.0   | MIT                                 |
| string-width                          | 8.3.0   | MIT                                 |
| string-width                          | 7.2.0   | MIT                                 |
| strip-ansi                            | 7.2.0   | MIT                                 |
| strip-json-comments                   | 2.0.1   | MIT                                 |
| tablemark                             | 4.1.0   | MIT                                 |
| tagged-tag                            | 1.0.0   | MIT                                 |
| text-table                            | 0.2.0   | MIT                                 |
| tinyglobby                            | 0.2.17  | MIT                                 |
| ts-api-utils                          | 2.5.0   | MIT                                 |
| type-check                            | 0.4.0   | MIT                                 |
| type-fest                             | 5.10.0  | (MIT OR CC0-1.0)                    |
| typescript                            | 5.9.3   | Apache-2.0                          |
| typescript-eslint                     | 8.74.0  | MIT                                 |
| uint8array-extras                     | 1.6.0   | MIT                                 |
| undici-types                          | 6.21.0  | MIT                                 |
| uri-js                                | 4.4.1   | BSD-2-Clause                        |
| visit-values                          | 2.0.0   | MIT                                 |
| which                                 | 2.0.2   | ISC                                 |
| word-wrap                             | 1.2.5   | MIT                                 |
| wordwrapjs                            | 5.1.1   | MIT                                 |
| wrap-ansi                             | 9.0.2   | MIT                                 |
| yocto-queue                           | 0.1.0   | MIT                                 |

</details>

## Third-party material committed in this repository

| File                         | Origin                                                | Licence                    |
| ---------------------------- | ----------------------------------------------------- | -------------------------- |
| `vendor/tiwizi-sdk-js/*.tgz` | Packed packages of tiwizi-sdk-js at the pinned commit | As stated in tiwizi-sdk-js |
