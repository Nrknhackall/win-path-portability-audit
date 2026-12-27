# win-path-portability-audit

Find path components under a directory that are invalid or collision-prone when moved to Windows: reserved device names (including names with extensions and spaces before the extension), forbidden characters, control characters, trailing ASCII spaces or periods, non-NFC Unicode, and names that collide under Windows-style case/trailing-dot normalization. It reports paths but never changes them. Symlinks and Windows reparse points such as directory junctions are skipped and not followed.

```powershell
py .\win_path_portability_audit.py C:\project\assets
py .\win_path_portability_audit.py C:\project\assets --format json
```

The checks follow Microsoft's [Windows file naming rules](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file). The console aliases `CONIN$` and `CONOUT$` are also treated as reserved device names ([Microsoft DOS device-name reference](https://learn.microsoft.com/en-us/windows/win32/devnotes/rtlisdosdevicename_u)). Collision normalization is a portability heuristic and can differ from filesystem-specific Unicode comparison. This checks name components, not maximum full path length (see that separate concern with other tools). Exit codes: `0` no findings, `1` findings or incomplete scan, `2` invalid root. Requires Python 3.10+.

Test with:

```powershell
py -m unittest discover -s tests -v
```

MIT License. See [LICENSE](LICENSE).
