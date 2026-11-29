# Add build environment and CI workflow files

This PR adds all the infrastructure-related components: cmake files, pre-commit, and GitHub workflows for building and deploying. It was tested here: https://github.com/RazorBest/bitcoinv2-wireshark-dissector-plugin/pull/1.

## Workflow files

The workflow files have been inspired by https://github.com/SecureAuthCorp/SAP-Dissection-plug-in-for-Wireshark and https://github.com/ChargePoint/wireshark-v2g. However, one thing was done in a way different from any of the examples I\'ve seen: Wireshark was built separately from the plugin.

In the reference workflow files, I\'ve seen two types of jobs: standalone build, and in-tree build. The standalone build fetches the development wireshark package from the operating system\'s repository, and links the plugin against the shared libraries. The in-tree build was cloning the wireshark repository, copying the the plugin files inside it, and compiling wireshark as a whole, together with the plugin.

But I observered something interesting when I inspected the standalone binary of my plugin:
```
bitcoinv2.so (interpreter => None)
    libwireshark.so.18 => /lib/x86_64-linux-gnu/libwireshark.so.18
        libglib-2.0.so.0 => /lib/x86_64-linux-gnu/libglib-2.0.so.0
        ...
    ...
    ...
    libwsutil.so.16 => /lib/x86_64-linux-gnu/libwsutil.so.16
        libgmodule-2.0.so.0 => /lib/x86_64-linux-gnu/libgmodule-2.0.so.0
    libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6
```

It was only depending on wireshark\'s shared libraries and libc. It\'s also [implied](https://github.com/wireshark/wireshark/tree/acc22ea47f1146878e41f7765bf5f6d61fd474e5/doc/plugins.example) that wireshark will try to stay compatible between major releases (not 100% guaranteed, though[1]). This means that if we want to compile our plugin separately from wireshark, we need to get right headers, and the libwireshark.so and libwsutil.so for the specific major.minor version of wireshark.

This means we should be able to fetch the wireshark source code for the specific major.minor version, compile it as is, find the shared libraries, and link our plugin against those. Moreover, it\'s possible to disable a lot of feature flags that still compile the libraries (see wireshark_build_config/CMakeUserPresets.json). My workflow file does exactly that.

### ubuntu.yml

This one has two jobs: `sytem-build` (as described earlier), and `repo-build` (described above). The `system-build` job only remains for sanity-checking. Similarly the `pre-commit-clang-tidy` job in `pre-commit.yml` also uses the current system as a reference.

The `repo-build` does the following:
- Uses a cached wireshark build if it was built in a past workflow
- Installs the dependencies necessary for building wireshark
- Clones the wireshark repo
- Copies the CMkaeUserPresets.json in the wireshark repo
- Builds wireshark using the custom preset
- Builds the plugin by first telling it where to find the Wireshark CMake package (which was also built in the previous step)
- Uploads the plugin\'s *.so file as an artifact

[1] Example of wireshark breaking the ABI: https://gitlab.com/wireshark/wireshark/-/work_items/17822


### windows.yml

This one was only one job: `repo-build`, which does the same thing as the ubuntu job.

Powershell ignores failing exes mid-script by default. I enabled the stop behaviour by default on pwsh.


### pre-commit.yml

This runs the pre-commit hook. The `pre-commit-simple` job runs everything by clang-tidy. The `pre-commit-clang-tidy` is separate, because we need the build flags, which are generated with `cmake --workflow debug`.

### ci.yml

This file combines ubuntu.yml and windows.yml, and runs pre-commit before them. This file is needed in order to run pre-commit only once.

### Caches in the workflow files

We need to build wireshark in order to link the plugin against it. However, a change in the plugin\'s code doesn\'t affect the wireshark\'s build outcome. So, I cached the wireshark build using `actions/cache`.

One issue with `actions/cache` is that it can also have partial matches of a key (prefix matches). What's weird is that in the case of a partial match, the caches are fetched, byt the `outputs.cache-hit` variable is not set to true. Nevertheless, I didn\'t need partial matches.

So, I used the `lookup-only` option, which only tells you if the cache entry exists, and `cache-hit` is set accordingly. If a key matches partially, `cache-hit` is not set to true. However, in this case, you need to restore and save the cache manually. So, I ended up using `actions/cache/restore` and `actions/cache/save`.

Pitfalls: don't add comment lines in the `path` list of the cache step. For example:
```
  path: |
    path1/src
    # This is path2
    path2/src
```
This would treat `# This is path2` as a file name.

---

## CMake

This one was done with the help of @m-barbu and his repository: https://github.com/m-barbu/ble_usb_hid_bridge, because I didn't aything about CMake.

A QOL improvement was creating `CMakePresets.json`. Instead of running `cmake -S . -B build -DCMAKE_BUILD_TYPE:STRING=Release`, you run `cmake --preset release`.

This project recognizes two types of actions:
- generate (e.g. `cmake --preset debug`)
- build (e.g. `cmake --build --preset release`)

Additionally, `CMakePresets.json` defines some [workflows](https://cmake.org/cmake/help/latest/manual/cmake-presets.7.html#id25) that can combine generate and build steps. So, instead of running `cmake --preset release && cmake --build --preset release`, you can just run `cmake --workflow release`.

Then, we have `CMakeLists.txt`, which describes how this plugin is compiled. Cmake commands are not case-sensitive. So, you can write `add_library(...)`, `ADD_LIBRARY(...)`, or `aDd_LiBrArY(...)`

Commands:
- `cmake_minimum_required()` - minimum version of CMake required
- `project()` - creates variables related to the project (such as project version), which can be used later
- `include()` - includes a [module](https://cmake.org/cmake/help/book/mastering-cmake/chapter/Modules.html) or a CMake file in the current context, making available functions, macros and variables
- `find_package()` - searches a module in the paths known to CMake. It has an effect similar to `include()`.
- `add_library()` - declares a library target in the project. In this project, we use a [module library](https://cmake.org/cmake/help/latest/manual/cmake-buildsystem.7.html#module-libraries).
- `set_target_properties` - given a target, configures it how it is built

`CMakeLists.txt` adds the `Wireshark` module and links the plugin against its shared libraries.

Custom functions are defined in the `cmake` directory, which are imported with `include`.


## Custom wireshark build options

Wireshark lets us specify custom build options with a file named `CMakeUserPresets.json`. These options are pretty generic and they work 95% regardless of the wireshark version. This file is at `wireshark_build_config/CMakeUserPresets.json`. We copy this file into wireshark's repo before building it.

We also have a file named `wireshark_build_config/patch_wireshark.ps1` that patches a bug in the 4.0 windows version. This bug is only triggered when `ENABLE_PCAP=OFF` (which is set by `CMakeUserPresets.json`).

## Particularities of the wireshark build

Another bug emerging from custom build options is that the `extcap` directory is not created no external capture plugins are enabled. Well, this is not the bug. The bug is that one of wireshark's CMake files contains the line `set_and_check(Wireshark_EXTCAP_INSTALL_DIR)`, which checks the existence of the directory. I fixed this by replacing the respective `set_and_check` with `set`, in WiresharkConfig.cmake, after the wireshark build.
