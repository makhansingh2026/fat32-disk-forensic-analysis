# Industrial Espionage — FAT32 Disk-Image Forensic Analysis

A manual, hex-level forensic investigation of a single FAT32 disk image suspected of containing evidence of industrial espionage. The image is dissected without GUI forensic suites: the partition table is parsed by hand from the MBR, the BIOS Parameter Block is decoded byte-by-byte, the FAT regions are walked manually, and every cluster offset that holds a directory entry or file payload is calculated and confirmed in a hex editor before the file is carved with `dd` and verified against its true file signature. The investigation recovers five deliberately disguised or hidden artifacts, locates a password concealed past the end of the declared file system, and uses it to extract a steganographic payload from a bitmap masquerading as a JPEG.

![Recovered tulips bitmap (BMP signature 42 4D) carved from a `.JPE` extension](images/51-tulips-recovered-bmp-image.png)

## At a glance

| Metric | Value |
| --- | --- |
| Disk image format | FAT32 (declared by BPB; MBR type byte disagrees — see report) |
| Partition size | 838,860,800 bytes (1,638,400 sectors × 512) |
| File-system declared size | 838,849,536 bytes (1,638,378 sectors × 512) |
| Slack region | 11,264 bytes (22 sectors) |
| Disguised / hidden artifacts recovered | 5 |
| Steganographic payload | 5 corporate bid amounts, BMP carrier, password-protected |
| Forensic primitives used | MBR / BPB parsing, FAT chain analysis, manual cluster offset arithmetic, file carving (`dd`), file-signature verification, slack-space search, steganalysis |

## Key findings

| # | Artifact | Location | Disguise | Actual content |
| --- | --- | --- | --- | --- |
| 1 | `bash_s~1` | `DESKTOP/` | Innocuous shell-related short name | ASCII string "I am hidden" |
| 2 | `save_me.jpg` (deleted) | `DOCUMENTS/` (cluster 13) | Unallocated, cluster mismatch | JPEG containing "HACKED" overlay |
| 3 | `ESSAG~1.DOC` | `DOWNLOADS/` (cluster 32) | `.DOC` extension on a ZIP/DOCX | Plaintext message from "Larry" referencing Stegotool, slack-space password, and a buyer named "James" |
| 4 | `CATCH_~1.MP3` | `MUSIC/` (cluster 16) | `.MP3` extension on a ZIP/DOCX | Word document with an embedded image |
| 5 | `TULIPS~1.JPE` | `PICTURES/` (cluster 36) | `.JPE` extension on a 24-bit BMP | Bitmap carrier hiding a steganographic payload behind password `Pass23W0rd` |
| 6 | `Pass23W0rd` | Beyond declared file system, offset `0x32106800` | Stored outside the FAT32 declared size | Password used to decrypt the steganographic payload in `TULIPS~1.JPE` |
| 7 | Hidden bidder list | Inside `TULIPS~1.JPE` | Steganographic concealment in BMP carrier | "Deloitte 100K, Herjavec 98K, KPMG 102K, PwC 87K, Oracle 136K" |

## Repository layout

```
Industrial-Espionage-Disk-Forensics/
├── README.md          <- this file (overview)
├── full-report.md     <- full case-study writeup with all evidence
├── images/            <- screenshots and recovered artifacts
├── LICENSE            <- MIT
└── .gitignore
```

## Methodology

The investigation followed a strict bottom-up procedure designed to require no GUI forensic suite — only a hex editor (HxD), shell utilities (`sha256sum`, `dd`, `file`), a hex/decimal converter, and a steganalysis tool (Stegotool) for the final extraction step. Every offset is derived from first principles, computed in both decimal and hexadecimal, and confirmed by manual navigation in the hex editor.

1. **Image integrity & chain of custody.** The original disk image was hashed (MD5 + SHA-256) and copied to a working duplicate. The duplicate's hashes were recomputed and compared to the originals to confirm no tampering. All subsequent analysis was performed against the duplicate; the original was preserved unaltered.

2. **MBR partition table parse.** Bytes `0x1BE`–`0x1FD` of sector 0 were decoded by hand into bootable flag, starting CHS, partition type, ending CHS, starting LBA, and size in sectors. Starting LBA × 512 yields the partition's start offset on the image. *(A discrepancy between the MBR partition-type byte (`0x06`, FAT16) and the BPB's FAT32-specific contents was noted as a forensic anomaly — see the report.)*

3. **BPB / boot sector decode.** The boot sector at the partition start was parsed for bytes-per-sector, sectors-per-cluster, reserved sectors, number of FATs, 32-bit total sectors, 32-bit FAT size, and the root-directory cluster reference. From these, the offsets of the FAT area, data region, and root directory were computed.

4. **Root directory and per-folder traversal.** Each long-filename / short-name pair in the root directory was parsed for attribute byte, high/low cluster word, and file size. Each subdirectory's first cluster was located by manual cluster-offset arithmetic (`DataRegionStart + (cluster − 2) × ClusterBytes`) and its entries were enumerated in the same way.

5. **File-signature verification.** For every file, the first bytes at the corresponding data offset were compared against known magic numbers (`FF D8 FF E0` JFIF, `50 4B 03 04` PK ZIP, `42 4D` BMP) to detect extension/contents mismatches.

6. **File carving.** Carving was performed with `dd if=… of=… bs=1 skip=<header_offset> count=<size>`, deriving the size from the directory entry or, where appropriate, from header-to-footer offset arithmetic. Each carved file was opened in its true viewer to confirm content.

7. **FAT chain analysis.** For both the apparently-deleted `save_me.jpg` (cluster 13) and the surviving `CATCH_~1.MP3` (cluster 16), the FAT entry at `FAT_Start + cluster × 4` was inspected to confirm whether the cluster was free, end-of-chain, or part of a multi-cluster chain.

8. **Slack-space and out-of-bounds search.** The difference between the partition's declared size (from MBR) and the file-system's declared size (from BPB) defines the partition slack. The disk image was extended past this slack range to find data stored beyond the declared file system — where the password `Pass23W0rd` was located.

9. **Steganalysis.** The recovered password was supplied to Stegotool against the carved `TULIPS~1.JPE` (a 24-bit BMP). The hidden payload — a list of corporate bid amounts — was then extracted.

## Tooling

`sha256sum`, `md5sum`, `dd`, `file`, `xdg-open`, HxD hex editor, RapidTables decimal-↔-hex converter, Mousepad / Microsoft Word (for content viewing of recovered DOC/DOCX files), Stegotool 9.21 (for BMP steganalysis).

## Reading order

For a quick overview, this README and the at-a-glance / key-findings tables above are sufficient. For the full investigation — partition-table arithmetic, BPB decode, every cluster offset, every FAT entry, every carve, the slack-space search, and the steganographic recovery — open [`full-report.md`](full-report.md).

## Author

**Makhan Singh** — Bachelor of Technology, Cybersecurity (Seneca Polytechnic, Toronto)
SPR400 — Computer Forensics
`msingh827@myseneca.ca`

## Acknowledgement & academic context

This case study is based on a forensic-analysis lab originally completed for SPR400 (Computer Forensics) at Seneca Polytechnic. The disk image and case scenario were provided by the course; the investigation, calculations, screenshots, and writeup are my own work. Personal identifiers (student ID, address) have been removed from the public version. This material is published as a portfolio piece to demonstrate hands-on disk-forensics methodology and is not a substitute for the original course deliverable.

## Disclaimer

The investigation in this repository was conducted entirely against an instructor-supplied disk image inside an isolated lab environment. No production systems, third-party services, or real corporate data were accessed during this analysis. Company names appearing in the recovered steganographic payload (Deloitte, Herjavec, KPMG, PwC, Oracle) are part of the fictional case scenario constructed for the lab; they do not represent any real bid or business arrangement. This material is published for educational purposes only.

## License

This repository is released under the [MIT License](LICENSE).
