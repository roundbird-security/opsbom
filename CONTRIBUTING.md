# Contributing

## Issues and pull requests

Issues and pull requests are welcome. Open an issue before a larger change, so that the approach is
agreed before the code is written. Report security problems privately as described in
[SECURITY.md](SECURITY.md).

## Sign-off (DCO)

Contributions to `posture/` are accepted under the GNU Affero General Public License version 3 only
(`AGPL-3.0-only`, [posture/LICENSE](posture/LICENSE)), the license of that directory. All other
contributions are accepted under the Apache License 2.0 ([LICENSE](LICENSE)). Every commit must carry a
`Signed-off-by:` line (`git commit -s`). With that line you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change or
otherwise have the right to submit it under the license of the files it changes.
For contributions to `posture/`, the maintainers may ask for a contributor license agreement.

## Rules for changes

- Keep the output valid CycloneDX 1.7. Collector-specific values go into
  `hexamind:obom:` properties; values of the posture report go into
  `hexamind:posture:` properties.
- A value that could not be measured is left out or marked as not measured.
  It must never be reported as `0`, `false` or an empty list.
- Comments say what is read and from where. Keep them short.
- `rsbom_builder.ps1`: no BOM, and ASCII only outside comments. The script is also
  run as `irm <url> | iex`, where Windows PowerShell 5.1 decodes the response as Latin-1.
- Do not add telemetry or a default upload endpoint.
- An option is added in three places at once: the parser, the header comment that `--help`
  prints, and the option tables in `docs/reference.md` and `docs/reference.ko.md`.
- An option that leaves a value out (`--no-...`) has the same name and the same environment variable in
  the Linux collector, the Windows collector and the converter.
- Keep the version constants in step: `RSBOM_BUILDER_VERSION` in both collectors and
  `CONVERTER_VERSION`. The three posture scripts carry a version of their own, the same in all three
  ("Output contract and versioning" in [posture/README.md](posture/README.md)).
- Posture items: follow "Adding or changing an item" in
  [posture/README.md](posture/README.md), including its wording rule, and the item contract in
  [posture/packs/README.md](posture/packs/README.md).
- Generated files are not edited by hand: `posture/posture_check.sh`, `posture/posture_check.ps1`,
  `posture/catalog/kisa-*.tsv` and `posture/tests/expect/*.expect` are written by
  `posture/tools/build_posture.py` from `posture/src/` (core fragments and `identity.tsv`) and
  `posture/packs/`.
- Text in a core fragment that belongs to one pack (a notice, an item id in a help example) comes from
  `identity.tsv`, so that a build without that pack does not carry it.
- The posture tools under `posture/tools/` run on Python 3.9 or later with the standard library only.
- `posture/packs.lock` and packs other than those of `posture/packs/official.txt` are not committed to this
  repository.

## Checks before a change

```sh
bash -n rsbom_builder.sh && bash -n obom/obom-convert.sh
bash tests/run.sh                                  # collector and converter fixtures; needs bash and jq
bash tests/ps1/run.sh                              # Windows collector allowance logic with stubbed cmdlets; needs docker
python3 posture/tools/build_posture.py --check     # posture checkers, catalog and expect files match their sources
python3 posture/tools/build_catalog.py --check     # the same, with the item and control counts
bash posture/tests/unit-build.sh                   # posture generator, packs, profiles and result fields
bash posture/tests/unit-posturectl.sh              # posture pack tool and static pack checks; needs git (pwsh, or
                                                   # docker with the PowerShell image of win/unit.sh, also checks
                                                   # its comment table against the PowerShell tokenizer)
python3 posture/tools/posturectl.py pack lint kisa-2026 && python3 posture/tools/posturectl.py pack lint opsbom-x
bash posture/tests/run-tests.sh                    # posture checker in containers; needs docker and python3
bash posture/tests/unit-mask.sh && bash posture/tests/unit-helpers.sh   # posture masking and helper functions
python3 posture/tests/wording_sweep.py             # no file under posture/ implies an official status
python3 posture/tests/validate_results.py --self-test   # result validator: values outside the schema patterns
bash posture/tests/win/unit.sh                     # Windows posture checker unit tests; needs docker
bash rsbom_builder.sh && jq -e '.bomFormat == "CycloneDX" and .specVersion == "1.7"' opsbom.cdx.json
```

`tests/e2e.sh` runs the real collector and installs stub commands under `/usr/local/sbin`. It
refuses to run outside a container. Run it as root in a throwaway container:

```sh
docker run --rm -v "$PWD:/src:ro" ubuntu:24.04 sh -c \
  'apt-get update -qq && apt-get install -y -qq jq openssl && bash /src/tests/e2e.sh'
```

ShellCheck, as in the workflow (PSScriptAnalyzer: run the `PSScriptAnalyzer (errors)` step of
`.github/workflows/ci.yml` in `pwsh`):

```sh
git ls-files -z '*.sh' ':(exclude)posture/src' ':(exclude)posture/packs' | xargs -0 docker run --rm -v "$PWD:/mnt:ro" -w /mnt \
  koalaman/shellcheck@sha256:bb596a0d169b85ddd81d8b6d3a2ff6d5baf5fca10b97f575ebc647c3dff62b3d -S warning
```

The workflow in `.github/workflows/ci.yml` runs on every push and pull request to `main`. It runs:

- ShellCheck and PSScriptAnalyzer;
- `tests/run.sh`, `tests/ps1/run.sh`, and `tests/e2e.sh` in an Ubuntu container;
- the posture tools under Python 3.9: each file of `posture/tools/` compiled, then `build_posture.py --check`,
  `posturectl.py pack list` and `pack lint` of the two official packs;
- `posture/tools/build_catalog.py --check` and `posture/tools/build_posture.py --check`;
- `posture/tests/unit-build.sh` and `posture/tests/unit-posturectl.sh`;
- `posturectl pack lint` of the two official packs;
- the posture masking and helper unit scripts and the wording sweep;
- `tests/ps1/windows.ps1` and `posture/tests/win/outdir.ps1` on Windows, under Windows PowerShell 5.1
  and PowerShell 7.

`.github/workflows/scanners.yml` runs `tests/scanners.sh` every week and on demand. Run it by hand
when a change touches purls, the OS component or the root component.

`posture/tests/validate_results.py --self-test`, `posture/tests/run-tests.sh`,
`posture/tests/win/unit.sh` and the Windows VM tests are run by hand. `posture/tests/run-tests.sh`
keeps the images it builds (`posture-test:*`). `posture/tests/win/unit.sh` stores the analyzer
module under `~/.cache/posture-pwsh-modules`.

Do not commit collector output. It describes the machine it ran on.

## Versioning and releases

Versions follow [Semantic Versioning](https://semver.org/). The output contract is the option
names, the environment variables, the exit codes, the `hexamind:obom:*` property names, the purl
format and the posture result schema. A change that breaks the contract is a major version. An
addition is a minor version. A fix is a patch version.

A released tag and its files are never changed. A defect in a release is fixed in a new version,
and the notes of each [release](https://github.com/roundbird-security/opsbom/releases) list what
changed, including security fixes. Only the latest release is supported.

Changes to `.github/`, to the release verification commands or to the key fingerprint in the
README are made by the maintainers only. Pull requests must not add network calls, downloaded
code, new runtime dependencies or obfuscated content.
