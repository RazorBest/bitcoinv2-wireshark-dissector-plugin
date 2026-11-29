# Bitcoin v2 Wireshark Plugin

Dissector for the BIP-324 protocol.

**Disclaimer**: Currently, the plugin only works for already decrypted streams. The issue is tracked here: https://github.com/RazorBest/bitcoinv2-wireshark-dissector-plugin/issues/4.

## Install

```
cmake --workflow release
```

Then, you can copy the shared library from `install/release/lib/bitcoinv2.so` (or `install/release/lib/bitcoinv2.dll`) in wireshark's plugin directory.

To let cmake automatically install the plugin in wireshark's plugin directory, you can run:
```
cmake --workflow release-system
```

There are also precompiled releases at [releases](https://github.com/RazorBest/bitcoinv2-wireshark-dissector-plugin/releases).

To find wireshark's plugin directory, please check [Finding the plugin directory](#finding-the-plugin-directory).

## Finding the plugin directory

This repo contains a compiled plugin. So, this guide will tell you where to put compiled plugins, not Lua plugins.

You can also check the [user's guide](https://www.wireshark.org/docs/wsug_html_chunked/ChPluginFolders.html).

Here, `X.Y` is wireshark's version.

The default paths on Windows are:
- Personal plugin folder: `%APPDATA%\Wireshark\plugins\X.Y\epan`
- Global plugin folder: `C:\Program Files\Wireshark\plugins\X.Y\epan`

The default paths on Unix are:
-  Personal plugin directory: `~/.local/lib/wireshark/plugins/X.Y/epan`
-  Global plugin directory: `/usr/lib/(...)/wireshark/plugins/X.Y/epan`

The default paths macOS are:
-  Personal plugin directory: `~/.local/lib/wireshark/plugins/X.Y/epan`
-  Global plugin directory: `/Applications/Wireshark.app/Contents/PlugIns/wireshark/X.Y/epan`

If you can't find the the default directories, you can also list them with tshark:
```
tshark -G folders # Example of output

Temp:                   /tmp
...
Personal Plugins:       /home/debian/.local/lib/wireshark/plugins/4.4
Global Plugins:         /usr/lib/x86_64-linux-gnu/wireshark/plugins/4.4
...
```

Or, through wireshark's GUI:
- Click `Help` -> `About Wireshark` -> `Folders`, and look for `Global Plugins` and `Personal Plugins`

---

## Contributing

This project is open to contributions. Check [CONTRIBUTING.md](CONTRIBUTING.md)
