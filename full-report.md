# Industrial Espionage — FAT32 Disk-Image Forensic Analysis

> **Case ID:** 1234 · **Date of analysis:** February 16 – February 26, 2025 · **Department:** Seneca Polytechnic — SPR400 Computer Forensics

## Executive summary

This investigation examined a single FAT32 disk image alleged to contain evidence of industrial espionage. The objectives were to confirm the image's integrity, map and analyze its FAT32 file system, identify any hidden or mislabeled files, and determine whether confidential information had been transferred to a third party. By manually examining the partition table and boot sector, then systematically locating and carving out files using their on-disk offsets and known signatures, the investigation surfaced multiple deliberate concealment techniques:

- **Mislabeled files.** Several files were given misleading extensions — a ZIP/DOCX masquerading as `.DOC`, a Word document hidden behind an `.MP3` extension, and a 24-bit BMP carrier hidden behind a `.JPE` extension.
- **Deleted-but-recoverable data.** An unallocated JPEG (`save_me.jpg`) showing a "HACKED" overlay remained recoverable from the data region after deletion.
- **Steganography.** A bitmap of "tulips" was used as a steganographic carrier for a list of corporate bid amounts. The decryption password was found stored beyond the declared file-system boundary on the disk image.
- **Out-of-bounds password storage.** The password `Pass23W0rd` was located at absolute offset `0x32106800` — past the end of the partition entirely — confirming intentional concealment.

These findings, combined with a recovered plaintext message from a person identified in the file as "Larry" (referencing buyer "James" and the use of a steganographic tool), are consistent with a coordinated effort to hide and transfer proprietary corporate-bid information.

## Scope

The analysis was limited to a single FAT32 disk image supplied as evidence. External drives, network storage, cloud accounts, and other devices were out of scope. The objective was to preserve evidentiary integrity and document each step in sufficient detail to support reproduction.

All subsequent analysis was performed on a verified working copy of the disk image rather than on the original media; cryptographic hashes (MD5 and SHA-256) of both the original and the working copy were recorded prior to examination and confirmed to match, ensuring that the original evidence was preserved unaltered throughout the investigation.

---

## 1. Image integrity and working copy

The original disk image was hashed before any examination, copied to a working duplicate, and the duplicate's hashes recomputed and compared. Identical hashes on both images confirmed that the working copy was a faithful, byte-for-byte duplicate.

```bash
# Hash the original
sha256sum evidence.img

# Copy to working duplicate
dd if=evidence.img of=evidence_copy.img bs=4M

# Hash the working copy and confirm match
sha256sum evidence_copy.img
```

All subsequent analysis was performed on `evidence_copy.img`.

---

## 2. MBR partition table

The MBR's first partition entry begins at offset `0x1BE` of the boot sector. The 16 bytes at `0x1BE`–`0x1CD` were parsed by hand into the standard MBR partition-record structure.

![MBR partition table viewed in hex editor at offset 0x1B0](images/04-mbr-partition-table.png)

**Table 1 — MBR partition entry decode (little-endian)**

| Byte range | Field | Hex (on disk) | Decimal value |
| --- | --- | --- | --- |
| 0 | Bootable flag | `00` | 0 |
| 1–3 | Starting CHS | `20 21 00` | 8480 |
| 4 | Partition Type | `06` | 6 |
| 5–7 | Ending CHS | `1C 36 66` | 6,698,524 |
| 8–11 | Starting LBA | `00 08 00 00` | 2,048 |
| 12–15 | Size in Sectors | `00 00 19 00` | 1,638,400 |

**Derived values**

```
Bytes per sector       = 512
Partition Start LBA    = 2,048
Partition Start Offset = 2,048 × 512  = 1,048,576 bytes  = 0x100000
Partition Size         = 1,638,400 × 512 = 838,860,800 bytes
```

> **Forensic note on the partition-type byte.** The MBR partition-type byte reads `0x06`, which corresponds to FAT16 (BIGDOS). However, the BPB contents in §3 are unambiguously FAT32 (32 reserved sectors, max-files-in-root = 0, populated 32-bit total-sectors and 32-bit FAT-size fields, root directory referenced via the cluster field at offsets 44–47). This discrepancy between the MBR and the BPB is itself a forensic anomaly — it may indicate that the partition was originally formatted FAT16 and later reformatted to FAT32 without updating the partition table, or that the image was deliberately modified to confuse automated tooling.

---

## 3. Boot sector / BPB decode

The BPB at the partition's start (`0x100000`) was parsed by hand.

![Boot sector at 0x100000](images/07-boot-sector-bpb.png)

Decimal-to-hex conversion was performed via [RapidTables](https://www.rapidtables.com/convert/number/decimal-to-hex.html):

![Converting partition start (1,048,576) to hex (0x100000)](images/06-conv-partition-start-decimal-to-hex.png)

**Table 2 — Boot sector / BPB decode**

| Byte range | Field | Hex | Decimal |
| --- | --- | --- | --- |
| 0–2 | Jump to boot code | (varies) | — |
| 3–10 | OEM name | (ASCII) | — |
| 11–12 | Bytes per sector | `00 02` | 512 |
| 13 | Sectors per cluster | `08` | 8 |
| 14–15 | Reserved area sectors | `20 00` | 32 |
| 16 | Number of FATs | `02` | 2 |
| 17–18 | Maximum files in root directory | `00 00` | 0 |
| 19–20 | Total sectors (16-bit) | `00 00` | 0 |
| 21 | Media type | `F8` | 248 |
| 22–23 | FAT size (16-bit) | `00 00` | 0 |
| 24–25 | Sectors per track | `3F 00` | 63 |
| 26–27 | Number of heads | `FF 00` | 255 |
| 28–31 | Sectors before partition start | `00 08 00 00` | 2,048 |
| 32–35 | Total sectors (32-bit) | `EA FF 18 00` | 1,638,378 |
| 36–39 | FAT size in sectors (32-bit) | `40 06 00 00` | 1,600 |
| 44–47 | Root directory cluster | `02 00 00 00` | 2 |

**FAT-area arithmetic**

```
FAT Start         = Partition Start + (Reserved Sectors × 512)
                  = 1,048,576 + (32 × 512)
                  = 1,048,576 + 16,384
                  = 1,064,960 bytes
                  = 0x104000
```

![FAT area visible at 0x104000](images/09-fat-area.png)

```
One FAT bytes     = 1,600 × 512    = 819,200
FAT-area bytes    = 2 × 819,200    = 1,638,400

Data Region Start = FAT Start + FAT-area bytes
                  = 1,064,960 + 1,638,400
                  = 2,703,360 bytes
                  = 0x294000

Root Dir Offset   = Data Region Start + (Root Cluster − 2) × ClusterBytes
                  = 2,703,360 + (2 − 2) × 4,096
                  = 2,703,360
                  = 0x294000
```

Cluster size: 8 sectors × 512 = **4,096 bytes per cluster**.

---

## 4. Root directory enumeration

The root directory at `0x294000` was enumerated. Each entry was parsed for long-filename / short-name pair, attribute byte, low-word and high-word cluster references, and file size.

![Root directory entries at 0x294000](images/11-root-directory-entries.png)

**Table 3 — Root directory entries**

| # | LFN name | Short name | Attribute | High word | Low word | Size | Allocated |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | DESKTOP | DESKTOP | 0x10 (dir) | 0x0000 | 0x0003 | 0 | Yes |
| 2 | DOCUMENTS | DOCUME~1 | 0x10 (dir) | 0x0000 | 0x0004 | 0 | Yes |
| 3 | DOWNLOADS | DOWNLO~1 | 0x10 (dir) | 0x0000 | 0x0005 | 0 | Yes |
| 4 | MUSIC | MUSIC | 0x10 (dir) | 0x0000 | 0x0006 | 0 | Yes |
| 5 | PICTURES | PICTURES | 0x10 (dir) | 0x0000 | 0x0007 | 0 | Yes |
| 6 | PUBLIC | PUBLIC | 0x10 (dir) | 0x0000 | 0x0008 | 0 | Yes |
| 7 | TEMPLATES | TEMPLA~1 | 0x10 (dir) | 0x0000 | 0x0009 | 0 | Yes |
| 8 | VIDEOS | VIDEOS | 0x10 (dir) | 0x0000 | 0x000A | 0 | Yes |

Cluster offsets are computed as:

```
ClusterOffset(n) = DataRegionStart + (n − 2) × (SectorsPerCluster × BytesPerSector)
                 = 2,703,360 + (n − 2) × 4,096
```

| Cluster | Folder | Decimal offset | Hex offset |
| --- | --- | --- | --- |
| 3 | DESKTOP | 2,707,456 | 0x295000 |
| 4 | DOCUMENTS | 2,711,552 | 0x296000 |
| 5 | DOWNLOADS | 2,715,648 | 0x297000 |
| 6 | MUSIC | 2,719,744 | 0x298000 |
| 7 | PICTURES | 2,723,840 | 0x299000 |
| 8 | PUBLIC | 2,727,936 | 0x29A000 |
| 9 | TEMPLATES | 2,732,032 | 0x29B000 |
| 10 | VIDEOS | 2,736,128 | 0x29C000 |

Each subdirectory was navigated to and its entries enumerated in turn.

---

## 5. Directory walk and file-signature checks

### 5.1 DESKTOP — `bash_s~1` ("I am hidden")

DESKTOP's first cluster (12) contains a single short-named file `bash_s~1` of 12 bytes. Navigating to its data offset (`0x29E000`) reveals the literal ASCII string `I am hidden`.

![DESKTOP/bash_s~1 contents at 0x29E000](images/29-desktop-bash-data.png)

The file is intentionally short and named so it could plausibly be mistaken for a Bash-related dotfile.

### 5.2 DOCUMENTS — deleted `save_me.jpg` (still recoverable)

DOCUMENTS's directory entry for `save_me.jpg` is marked **unallocated** (the `0xE5` deletion flag at the start of the LFN entry). The file's first cluster is recorded as 13, with a size of 10,843 bytes.

```
ClusterOffset(13) = 2,703,360 + (13 − 2) × 4,096 = 2,748,416  = 0x29F000
```

The FAT entry for cluster 13 is at offset `0x104000 + 13 × 4 = 0x104034`, which holds `00 00 00 00` — confirming cluster 13 is no longer chained.

![FAT entry for cluster 13 — all zeros = unallocated](images/32-fat-cluster13-unallocated.png)

Because the data region itself is not zeroed at deletion, the file is still recoverable by carving from the JPEG SOI through the EOI marker (see §6.1).

### 5.3 DOWNLOADS — `ESSAG~1.DOC` is actually a ZIP/DOCX

DOWNLOADS holds entries for what appear to be two related files: a long filename `Larry.docx` (deleted), a long filename `Message_from...` (deleted), and a surviving short-named file `ESSAG~1.DOC` at cluster 32 with size 12,800 bytes. Examining the first four bytes at the file's data offset reveals the ZIP signature, not a Word `D0 CF 11 E0` `.doc` header:

```
ClusterOffset(32) = 2,703,360 + (32 − 2) × 4,096 = 2,826,240  = 0x2B2000
```

![DOWNLOADS file: bytes at 0x2B2000 begin with 50 4B 03 04 — PK ZIP signature](images/34-downloads-essag-zip-header.png)

The `.DOC` extension is misleading — the file is internally a ZIP container (i.e., a `.docx`/`.zip`) renamed to `.DOC`.

### 5.4 MUSIC — `CATCH_~1.MP3` is also a ZIP/DOCX

MUSIC holds entries for a deleted `ou_ca…docx`, a deleted `Catch_me_if…docx`, and a surviving allocated `CATCH_~1.MP3` at cluster 16 with size 64,727 bytes. Critically, an unallocated `CATCH_~1.DOC` of identical size also appears in the directory — a strong indicator that the same file was renamed from `.DOC` to `.MP3`.

```
ClusterOffset(16) = 2,703,360 + (16 − 2) × 4,096 = 2,760,704  = 0x2A2000
```

The first four bytes confirm this is again a ZIP container:

![MUSIC file: bytes at 0x2A2000 begin with 50 4B 03 04 — PK ZIP signature](images/36-music-catch-zip-header.png)

The cluster-chain length is also worth confirming. The file is `64,727 / 4,096 ≈ 15.8` clusters, so 16 clusters are needed. The FAT entry for cluster 16 is at:

```
0x104000 + 16 × 4 = 0x104040
```

— and indeed the FAT shows cluster 16 begins a 16-cluster chain.

### 5.5 PICTURES — `TULIPS~1.JPE` is actually a 24-bit BMP

PICTURES holds a single entry: long filename `Tulip.jpeg`, short name `TULIPS~1.JPE`, cluster 36, size 2,359,350 bytes.

```
ClusterOffset(36) = 2,703,360 + (36 − 2) × 4,096 = 2,842,624  = 0x2B6000
```

The first two bytes at the data offset are `42 4D` — the BMP signature ("BM"), not JPEG.

![PICTURES file: bytes at 0x2B6000 begin with 42 4D — BMP signature](images/38-pictures-tulips-bmp-header.png)

The file is therefore a Windows bitmap masquerading as a JPEG — a prerequisite for the steganography step in §7.

### 5.6 PUBLIC, TEMPLATES, VIDEOS — empty

These folders contain only the `.` and `..` self-references. No additional entries.

---

## 6. File carving

Each surviving disguised file was carved with `dd`, using `bs=1` (byte-level) and a `skip` offset equal to the data region's start, with `count` derived either from the directory size or from header-to-footer offset arithmetic. Each carved file was verified against `file(1)` and opened in its true viewer.

### 6.1 `save_me.jpg` (recovered from unallocated cluster 13)

The JPEG starts at cluster 13's data offset (`0x29F000` = 2,748,416). The end is identified by scanning forward to the JPEG end-of-image marker `FF D9` at offset `0x2A1A5A` = 2,759,258.

![JPEG header (FF D8 FF E0 / JFIF) and footer (FF D9) in hex view](images/39-aveme-jpeg-header-footer.png)

```
size = (footer - header) + 1
     = (2,759,258 - 2,748,416) + 1
     = 10,843 bytes  ✓ (matches directory size)
```

```bash
dd if=evidence_copy.img of=recovered_save_me.jpg \
   bs=1 skip=2748416 count=10843
file recovered_save_me.jpg     # → JPEG image data, JFIF standard 1.01
```

The recovered image displays a "HACKED" overlay over a scrolling-binary background:

![Recovered save_me.jpg — HACKED](images/41-aveme-recovered-hacked-image.png)

### 6.2 `ESSAG~1.DOC` (actually a DOCX)

```
header offset = ClusterOffset(32) = 2,826,240
size from dir = 12,800
end offset    = 2,826,240 + 12,800 - 1 = 2,839,039
```

![ESSAG~1.DOC header bytes (50 4B 03 04 — PK)](images/42-essag-doc-header-bytes.png)

```bash
dd if=evidence_copy.img of=recovered_ESSAG.docx \
   bs=1 skip=2826240 count=12800
```

Opened in a text editor, the document contains a plaintext message (presented verbatim from the recovered file):

![Recovered ESSAG~1 — plaintext message from "Larry"](images/44-essag-larry-message-text.png)

> **"Hi James, I was able to proceed as planned. In Tulips, I have the list of companies which made offer. I hide the message using a tool called StegoTool. You should use the same tool to recover the list of offers from the documents we are selling. You can find the password in partition slack space. Since you said you will pay 5K above the highest offer, the code is yours. Let's meet next week in person. Make sure to bring the money in cash and I give you the code. Regards, Larry"**

This message is the investigation's most direct evidence of intent: it names the buyer (James), the steganographic tool (StegoTool), the password's storage location (partition slack), the payment arrangement, and instructions to meet in person with cash.

### 6.3 `CATCH_~1.MP3` (actually a DOCX)

```
header offset = ClusterOffset(16) = 2,760,704
size from dir = 64,727
end offset    = 2,760,704 + 64,727 - 1 = 2,825,430
```

![CATCH_~1.MP3 header bytes (50 4B 03 04 — PK)](images/45-catch-mp3-header-bytes.png)

```bash
dd if=evidence_copy.img of=recovered_CATCH.docx \
   bs=1 skip=2760704 count=64727
```

Opened in Word, the recovered DOCX contains a single embedded image — a meme:

![Recovered CATCH_~1 — embedded meme](images/47-catch-recovered-meme-image.png)

The DOCX is largely a decoy; its evidentiary value lies in confirming the extension swap, not its contents.

> **Note.** A `doc2txt` extraction was attempted first but could not parse the DOCX cleanly; the file was opened in Microsoft Word for content inspection.

### 6.4 `TULIPS~1.JPE` (actually a 24-bit BMP)

```
header offset = ClusterOffset(36) = 2,842,624   (BMP "BM" signature here)
size from dir = 2,359,350
end offset    = 2,842,624 + 2,359,350 - 1 = 5,201,973
```

![TULIPS~1.JPE header bytes — BM signature](images/48-tulips-jpe-header.png)

![TULIPS~1.JPE footer bytes](images/49-tulips-jpe-footer.png)

```bash
dd if=evidence_copy.img of=recovered_TULIPS.bmp \
   bs=1 skip=2842624 count=2359350
file recovered_TULIPS.bmp      # → PC bitmap, Windows 3.x format, 1024 x 768 x 24
```

Opened in an image viewer, the BMP displays a tulip field:

![Recovered TULIPS~1 — bitmap of tulips](images/51-tulips-recovered-bmp-image.png)

By itself the bitmap is innocuous — but Larry's message in §6.2 explicitly names this file as a steganographic carrier, with the password stored in partition slack space.

---

## 7. Slack-space search and steganographic recovery

### 7.1 Computing the partition slack region

The partition's declared size (from the MBR) is larger than the file system's declared size (from the BPB). The difference is partition slack — space that the file system does not address but that lives inside the partition.

```
Partition size  (MBR)  = 1,638,400 sectors × 512 = 838,860,800 bytes
File-system size (BPB) = 1,638,378 sectors × 512 = 838,849,536 bytes
Partition slack         = 838,860,800 − 838,849,536 = 11,264 bytes (22 sectors)

Slack start (absolute)  = Partition Start Offset + File System size
                        = 0x100000 + 0x31FFD400
                        = 0x320FD400
Slack end (absolute)    = Partition Start Offset + Partition size
                        = 0x100000 + 0x32000000
                        = 0x32100000
```

### 7.2 Locating the password

A search of and beyond the partition slack region revealed the ASCII string `Pass23W0rd` at absolute offset `0x32106800`:

![Pass23W0rd ASCII in disk image at 0x32106800](images/52-pass23word-slack-space.png)

`0x32106800` = 839,936,000 bytes — that is **outside the partition entirely** (partition end = `0x32100000`). The password sits in the unaddressed image region beyond the declared partition, which is consistent with deliberate concealment: it would not be visible to any operating system mounting the partition normally.

### 7.3 Steganographic recovery

The recovered BMP `TULIPS~1.JPE` was loaded into Stegotool 9.21 with `Pass23W0rd` as the symmetric key. The hidden payload is a list of corporate bid amounts:

![Stegotool recovering the hidden bidder list](images/53-stegotool-recovered-bidders.png)

> **Recovered payload:** "Deloitte 100K, Herjavec 98K, KPMG 102K, PwC 87K, Oracle 136K."

This payload — corporate bid amounts attributed to named companies — is the substantive contraband in the case and the direct corroboration of Larry's plaintext message naming the bitmap as the carrier.

---

## 8. Summary of disguise techniques

| File | Folder | Disguise method | True content |
| --- | --- | --- | --- |
| `bash_s~1` | DESKTOP | Innocuous shell-related short name | ASCII string "I am hidden" |
| `save_me.jpg` (deleted) | DOCUMENTS | Marked unallocated; recoverable by carving from header to JPEG EOI | JPEG with HACKED overlay |
| `ESSAG~1.DOC` | DOWNLOADS | `.DOC` extension on a ZIP/DOCX; long filename `Larry.docx` deleted | Plaintext message naming buyer, tool, and password location |
| `CATCH_~1.MP3` | MUSIC | `.MP3` extension on a ZIP/DOCX; matching `CATCH_~1.DOC` deleted | Word document with embedded meme (decoy) |
| `TULIPS~1.JPE` | PICTURES | `.JPE` extension on a 24-bit BMP carrier; payload password-protected via Stegotool | Bitmap of tulips concealing a list of bid amounts |
| `Pass23W0rd` | Beyond declared FS | Stored at offset `0x32106800`, past the partition's declared end | Steganographic decryption key |

---

## 9. Tools used

| Tool | Version | Source | Use |
| --- | --- | --- | --- |
| `dd` | 8.3 | GNU coreutils | Byte-precise file carving from disk image |
| `sha256sum` / `md5sum` | 8.3 | GNU coreutils | Image-integrity hashing |
| `file` | — | GNU file | Magic-number based content type identification |
| HxD hex editor | 2.9.7 | Maël Hörz | Manual byte-level inspection of MBR, BPB, FAT, data region |
| RapidTables decimal/hex converter | online | rapidtables.com | Decimal ↔ hexadecimal conversion |
| Mousepad | — | Xfce | Plaintext viewing of recovered DOCX content |
| Microsoft Word | 2021 | Microsoft | Opening recovered DOCX files |
| Default image viewer (Kali) | — | — | Viewing recovered JPEG / BMP files |
| Stegotool | 9.21 | (source attribution preserved as supplied for the lab) | BMP steganalysis with symmetric key |

---

## 10. Findings and conclusion

The forensic analysis indicates that the disk image contains multiple pieces of evidence pointing to the unauthorized handling and concealment of sensitive corporate-bid information. Several files were deliberately disguised (via false extensions) or hidden (via steganography and out-of-bounds storage). References in the recovered plaintext to specific companies (Deloitte, Herjavec, KPMG, PwC, Oracle) and to a buyer ("James"), together with explicit mention of bid amounts ("offers"), are consistent with a scheme to sell or negotiate proprietary corporate-bid data. The presence of a password-protected steganographic image whose decryption key is stored beyond the declared file-system boundary is consistent with the position that the suspect knowingly attempted to obfuscate the data to avoid detection. These findings may provide a basis for further investigation or for potential legal action regarding industrial espionage.

A strict chain-of-custody process — hashing the original media, working only against a verified duplicate, documenting every offset and every command — was maintained throughout. The evidence gleaned from the disk image is consistent with the alleged industrial espionage and indicates a deliberate, multi-layered approach to concealing data: false extensions to mislead casual inspection, steganography to hide the substantive payload inside an apparently-innocuous bitmap, and out-of-bounds storage to keep the decryption key invisible to any normal mount of the file system.

---

## Appendix: every offset, in one table

For quick reference, every absolute disk-image offset referenced in this report.

| Offset (hex) | Offset (decimal) | What's here |
| --- | --- | --- |
| `0x000001BE` | 446 | First MBR partition record |
| `0x00100000` | 1,048,576 | Partition start / boot sector |
| `0x00104000` | 1,064,960 | FAT #1 start |
| `0x00104034` | 1,065,012 | FAT entry for cluster 13 (DOCUMENTS/save_me.jpg — unallocated) |
| `0x00104040` | 1,065,024 | FAT entry for cluster 16 (MUSIC/CATCH_~1.MP3 — chain start) |
| `0x00294000` | 2,703,360 | Data region start / root directory |
| `0x00295000` | 2,707,456 | DESKTOP cluster 3 |
| `0x00296000` | 2,711,552 | DOCUMENTS cluster 4 |
| `0x00297000` | 2,715,648 | DOWNLOADS cluster 5 |
| `0x00298000` | 2,719,744 | MUSIC cluster 6 |
| `0x00299000` | 2,723,840 | PICTURES cluster 7 |
| `0x0029A000` | 2,727,936 | PUBLIC cluster 8 |
| `0x0029B000` | 2,732,032 | TEMPLATES cluster 9 |
| `0x0029C000` | 2,736,128 | VIDEOS cluster 10 |
| `0x0029E000` | 2,744,320 | DESKTOP/bash_s~1 (cluster 12) |
| `0x0029F000` | 2,748,416 | DOCUMENTS/save_me.jpg JPEG header (cluster 13, deleted) |
| `0x002A1A5A` | 2,759,258 | save_me.jpg JPEG EOI (`FF D9`) |
| `0x002A2000` | 2,760,704 | MUSIC/CATCH_~1.MP3 ZIP header (cluster 16) |
| `0x002B2000` | 2,826,240 | DOWNLOADS/ESSAG~1.DOC ZIP header (cluster 32) |
| `0x002B6000` | 2,842,624 | PICTURES/TULIPS~1.JPE BMP header (cluster 36) |
| `0x004F6435` | 5,201,973 | TULIPS~1.JPE BMP last byte |
| `0x320FD400` | 839,898,112 | Partition slack start (absolute) |
| `0x32100000` | 839,909,376 | Partition end (absolute) |
| `0x32106800` | 839,936,000 | `Pass23W0rd` ASCII string (outside partition) |
