# Bitcoin v2 Wireshark Plugin

## Install

```
cmake --workflow release
```

Then, you can copy the shared library from `install/release/lib/bitcoinv2.so` wherever you want.

To let cmake automatically install the plugin in wireshark's plugin directory, you can run:
```
cmake --workflow release-system
```

## Dependencies

```
sudo apt install build-essential cmake wireshark-dev
```
