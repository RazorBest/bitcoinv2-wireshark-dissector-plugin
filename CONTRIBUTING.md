# Contributing to the bitcoin v2 wireshark plugin

Thanks for helping out!

The project is young. Any contributions are welcome.

By contributing, you agree that your work is released under the project's license, [GPL-2.0](LICENSE).

## Setting up

```
sudo apt install build-essential cmake ninja-build wireshark-dev pipx
pipx install pre-commit
pre-commit install
```

## Building

```
cmake --workflow debug # or release
```

The plugin ends up in the install directory (`bitcoinv2.so` or `bitcoinv2.dll`).

To install it directly into wireshark's plugin directory:
```
cmake --workflow release-system
```

### Building against a specific Wireshark version

CI builds Wireshark from source for each supported version and links the plugin against it. To reproduce that locally, build  wireshark using `wireshark_build_config/CMakeUserPresets.json` (the exact steps are in [`.github/workflows/ubuntu.yml`](.github/workflows/ubuntu.yml); the reasoning is in [`doc/ci.md`](doc/ci.md)).

Then, assuming you've installed the wireshark binaries in `./wireshark/install`, run from the root of this repo:
```
WIRESHARK_CMAKE_PACKAGE_SEARCH_PATH=./wireshark/install cmake --workflow release
```

## Code guidelines

- **C11, no compiler extensions** (`CMAKE_C_EXTENSIONS` is off).
- **Stay compatible with every Wireshark version in the CI matrix.** Wireshark's API changes between releases.
- **Automatic linting and formatting** is ensured by `pre-commit`. Please use it
- If you stumble upon particularities of wireshark, document them (preferably, directly in the code). There aren't a lot of dissector tutorials.

## Before opening a pull request

```
cmake --workflow debug
pre-commit run --all-files
```

This runs whitespace/yaml checks, `gersemi` (cmake formatting), `actionlint`, `clang-format` and `clang-tidy`. `clang-tidy` needs build flags: you can generate them with `cmake --workflow debug`.

There's no automated test suite yet. Please describe how you verified your change (e.g. which capture file you dissected, in which wireshark version).

## Continuous integration

- Every PR to `main` runs `ci.yml`: pre-commit first, then ubuntu and windows builds across the wireshark version matrix.
- If you change anything in `wireshark_build_config/`, expect a slow first run: it's part of the wireshark build cache key, so the cache is rebuilt.
- If you edit a workflow, keep artifact names in the form `release-<os>-<arch>-wireshark-<branch>`, because `release.yml` parses them.

## Pull requests

- Fork, branch from `main`, and keep each PR to one logical change.
- Link the issue your PR addresses, if there is one.

## Reporting bugs

Please include your wireshark version, os, plugin version, and, if you can share it, a minimal capture that reproduces the problem. Remove anything sensitive from captures first.

## Releases (maintainers)

Push a tag matching `v*`. `release.yml` takes the binaries from the successful CI run for that commit, zips them per os, architecture and wireshark version, adds `SHA256SUMS`, and creates a github release.
After the release, bump the version in `CMakeLists.txt`.


## AI usage

Using generative AI is allowed in this project. However, using AI in PR descriptions and review comments is not allowed.

The maintainers take responsibility of the code merged to main, and contributors should try not making their job harder. Even if you generate code with AI, we expect from you to review it and test it locally.
