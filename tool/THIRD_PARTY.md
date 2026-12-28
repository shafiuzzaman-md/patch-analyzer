# Third-party code

Some test targets are reduced copies of functions from open-source projects. Each keeps its
upstream licence, which applies to that file only, whatever the licence of the rest of this
repository. The upstream copyright belongs to the authors of each project.

| Files | Upstream project and file | Licence |
| :--- | :--- | :--- |
| `targets/strntol/`, `targets/arvo11007/`, `regiondiff_test/strntol64_*.inc` | libgit2, `util.c` | GPL-2.0 with the libgit2 linking exception |
| `targets/arvo11633/` | Wireshark, `epan/dissectors/packet-cdma2k.c` | GPL-2.0-or-later |
| `targets/arvo11657/` | HarfBuzz, `hb-machinery.hh` | MIT (the HarfBuzz "Old MIT" licence) |
| `targets/flacrice/` | FLAC, `libFLAC/bitreader.c` | BSD-3-Clause (Xiph.Org), notice kept in each file |
| `targets/xmlenc/` | libxml2, `parser.c` | MIT |
| `targets/arvo25885/` | OpenSC, `libopensc/pkcs15-itacns.c` | LGPL-2.1-or-later |

Upstream sources:
- libgit2: https://github.com/libgit2/libgit2 (licence in `COPYING`)
- Wireshark: https://gitlab.com/wireshark/wireshark (licence in `COPYING`)
- HarfBuzz: https://github.com/harfbuzz/harfbuzz (licence in `COPYING`)
- FLAC: https://github.com/xiph/flac (licence in `COPYING.Xiph`)
- libxml2: https://gitlab.gnome.org/GNOME/libxml2 (licence in `Copyright`)
- OpenSC: https://github.com/OpenSC/OpenSC (licence in `COPYING`)
