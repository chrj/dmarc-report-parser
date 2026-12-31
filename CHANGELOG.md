# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.1](https://github.com/chrj/dmarc-report-parser/compare/v0.4.0...v0.4.1) - 2026-12-31

### Other

- pin GitHub Actions to commit SHAs ([#83](https://github.com/chrj/dmarc-report-parser/pull/83))

## [0.4.0](https://github.com/chrj/dmarc-report-parser/compare/v0.3.0...v0.4.0) - 2026-12-26

### Changed

- [**breaking**] remove the quick-xml type from `Error::Parse` ([#79](https://github.com/chrj/dmarc-report-parser/pull/79)). `Error::Parse` contains the new type `ParseError`, and `Error` does not implement `From<quick_xml::DeError>`. If your code uses `quick_xml::DeError` from `Error::Parse`, use `ParseError` and its text.

## [0.3.0](https://github.com/chrj/dmarc-report-parser/compare/v0.2.7...v0.3.0) - 2026-12-26

### Changed

- [**breaking**] `Error::Parse` contains `quick_xml::DeError` from quick-xml 0.43. If your code uses this type, update quick-xml to 0.43.
- *(deps)* bump quick-xml from 0.42.0 to 0.43.0 ([#77](https://github.com/chrj/dmarc-report-parser/pull/77))

## [0.2.7](https://github.com/chrj/dmarc-report-parser/compare/v0.2.6...v0.2.7) - 2026-12-18

### Security

- *(deps)* [69] update serde_json to 1.0.157 for [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649), [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650) and [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659) ([#73](https://github.com/chrj/dmarc-report-parser/pull/73))

### Other

- update Cargo.lock dependencies

## [0.2.6](https://github.com/chrj/dmarc-report-parser/compare/v0.2.5...v0.2.6) - 2026-12-03

### Fixed

- *(deps)* [61] replace chrono with jiff ([#68](https://github.com/chrj/dmarc-report-parser/pull/68))

## [0.2.5](https://github.com/chrj/dmarc-report-parser/compare/v0.2.4...v0.2.5) - 2026-12-03

### Other

- build the aarch64-apple-darwin release on macos-15 ([#65](https://github.com/chrj/dmarc-report-parser/pull/65))

## [0.2.4](https://github.com/chrj/dmarc-report-parser/compare/v0.2.3...v0.2.4) - 2026-11-27

### Other

- *(deps)* bump the cargo-deps group with 2 updates ([#63](https://github.com/chrj/dmarc-report-parser/pull/63))
- *(deps)* bump the cargo-deps group across 1 directory with 2 updates ([#62](https://github.com/chrj/dmarc-report-parser/pull/62))
- fix the security audit when it finds a warning ([#59](https://github.com/chrj/dmarc-report-parser/pull/59))

## [0.2.3](https://github.com/chrj/dmarc-report-parser/compare/v0.2.2...v0.2.3) - 2026-10-23

### Fixed

- limit the decompressed size of zip and gzip reports ([#56](https://github.com/chrj/dmarc-report-parser/pull/56))

### Other

- *(deps)* bump zip from 8.6.0 to 9.0.0 ([#52](https://github.com/chrj/dmarc-report-parser/pull/52))
- *(deps)* bump thiserror ([#51](https://github.com/chrj/dmarc-report-parser/pull/51))
- *(deps)* bump clap from 4.6.6 to 4.6.7 in the cargo-deps group ([#50](https://github.com/chrj/dmarc-report-parser/pull/50))
- compile the README examples ([#48](https://github.com/chrj/dmarc-report-parser/pull/48))

## [0.2.2](https://github.com/chrj/dmarc-report-parser/compare/v0.2.1...v0.2.2) - 2026-09-04

### Other

- *(deps)* bump flate2 from 1.1.9 to 1.1.10 in the cargo-deps group ([#47](https://github.com/chrj/dmarc-report-parser/pull/47))
- *(deps)* bump quick-xml from 0.41.0 to 0.42.0 ([#46](https://github.com/chrj/dmarc-report-parser/pull/46))
- let dist own the action versions of the release workflow ([#45](https://github.com/chrj/dmarc-report-parser/pull/45))
- warn on missing documentation ([#43](https://github.com/chrj/dmarc-report-parser/pull/43))
- bump the actions group with 5 updates ([#41](https://github.com/chrj/dmarc-report-parser/pull/41))
- *(deps)* bump the cargo-deps group with 6 updates ([#42](https://github.com/chrj/dmarc-report-parser/pull/42))
- add dependabot configuration ([#39](https://github.com/chrj/dmarc-report-parser/pull/39))

## [0.2.1](https://github.com/chrj/dmarc-report-parser/compare/v0.2.0...v0.2.1) - 2026-08-04

### Fixed

- [37] Update anyhow to 1.0.104. ([#38](https://github.com/chrj/dmarc-report-parser/pull/38))
- [33][34] Upgrade quick-xml to 0.41. ([#35](https://github.com/chrj/dmarc-report-parser/pull/35))

## [0.2.0](https://github.com/chrj/dmarc-report-parser/compare/v0.1.8...v0.2.0) - 2026-04-15

### Fixed

- Use path.extension for extension parsing, CLI tests. ([#26](https://github.com/chrj/dmarc-report-parser/pull/26))

### Other

- Update CI for branch deletion. ([#24](https://github.com/chrj/dmarc-report-parser/pull/24))

## [0.1.8](https://github.com/chrj/dmarc-report-parser/compare/v0.1.7...v0.1.8) - 2026-04-13

### Other

- Release automation. ([#22](https://github.com/chrj/dmarc-report-parser/pull/22))
- Release automation. ([#21](https://github.com/chrj/dmarc-report-parser/pull/21))

## [0.1.7](https://github.com/chrj/dmarc-report-parser/compare/v0.1.6...v0.1.7) - 2026-04-13

### Other

- Release automation. ([#19](https://github.com/chrj/dmarc-report-parser/pull/19))

## [0.1.6](https://github.com/chrj/dmarc-report-parser/compare/v0.1.5...v0.1.6) - 2026-04-13

### Other

- Release automation. ([#17](https://github.com/chrj/dmarc-report-parser/pull/17))

## [0.1.5](https://github.com/chrj/dmarc-report-parser/compare/v0.1.4...v0.1.5) - 2026-04-13

### Other

- Another attempt at fixing cargo-dist. ([#15](https://github.com/chrj/dmarc-report-parser/pull/15))

## [0.1.4](https://github.com/chrj/dmarc-report-parser/compare/v0.1.3...v0.1.4) - 2026-04-13

### Other

- Fixing cargo dist. ([#13](https://github.com/chrj/dmarc-report-parser/pull/13))

## [0.1.3](https://github.com/chrj/dmarc-report-parser/compare/v0.1.2...v0.1.3) - 2026-04-13

### Other

- Artifacts before targets. ([#11](https://github.com/chrj/dmarc-report-parser/pull/11))

## [0.1.2](https://github.com/chrj/dmarc-report-parser/compare/v0.1.1...v0.1.2) - 2026-04-13

### Other

- Added a couple badges to the README. ([#10](https://github.com/chrj/dmarc-report-parser/pull/10))
- Build local artifacts only. ([#8](https://github.com/chrj/dmarc-report-parser/pull/8))

## [0.1.1](https://github.com/chrj/dmarc-report-parser/compare/v0.1.0...v0.1.1) - 2026-04-13

### Fixed

- Release automation GH token. ([#7](https://github.com/chrj/dmarc-report-parser/pull/7))
- Build. ([#6](https://github.com/chrj/dmarc-report-parser/pull/6))
