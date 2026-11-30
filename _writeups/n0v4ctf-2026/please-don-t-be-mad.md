---
title: Please Don't Be Mad
challenge_type: Forensics
difficulty: hard
author: zeroD
writeup_author: "@xabito"
competition: n0v4ctf-2026
summary: |-
  My girlfriend is mad at me because I completely forgot what everyone used to call her as a kid.

  While she was asleep, I secretly imaged her old drive. Help me out before I end up sleeping on the couch tonight!

  Flag format: NVR{nickname} (all lowercase, e.g. NVR{little_bee})
connections: []
attachments:
  - title: challenge.E01
    unavailable: true
---

## Recon

The download is `challenge.E01`, 239 MB on disk, and the story asks for one specific fact, the girlfriend's childhood nickname, with the description's example showing the flag is that nickname in lowercase with underscores instead of spaces. E01 is the EnCase Evidence format, a chunked wrapper around a raw disk image that can compress and checksum the image as it goes. So this is a search problem on a disk image, and we worked it the usual way: identify the image, inventory the volume, work through the file layer, then chase deleted data.

### Reading the container

`ewfinfo` from libewf reads the container's own metadata:

```console
$ ewfinfo challenge.E01
...
 File format:  FTK Imager
 Sectors per chunk: 64
 Compression method: deflate
 Compression level: no compression
...
 Media size:  2.4 GiB (2621440000 bytes)

Digest hash information
 MD5:   277975fbba71b5a4c8a6a0f5f26b62c4
```

Two facts here shape the whole approach. The container holds a 2.4 GiB physical disk, and its chunks are deflate-compressed even though the level field says "no compression". Our very first move, grepping the raw `.E01` for `NVR{` and nickname keywords, only produced garbage hits inside binary noise, because the file on disk is deflate chunks rather than volume bytes. Every search after that went through the EWF layer, which the Sleuth Kit tools do natively.

The partition table and file system came next:

```console
$ mmls challenge.E01
DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000000127   0000000128   Unallocated
002:  000:000   0000000128   0005113983   0005113856   NTFS / exFAT (0x07)
003:  -------   0005113984   0005119999   0000006016   Unallocated
```

One NTFS volume starting at sector 128, so every TSK command takes `-o 128`:

```console
$ fsstat -o 128 challenge.E01
FILE SYSTEM INFORMATION
...
Volume Name: New Volume
...
Range: 0 - 768
...
Cluster Size: 4096
Total Cluster Range: 0 - 639230
```

Only 769 MFT entries for a 2.4 GiB disk, so this is a small synthetic volume.

### The volume layout and the diary

`fls` inventories it:

```console
$ fls -r -p -o 128 challenge.E01
d/d 38-144-5: Desktop_Archive
d/d 39-144-1: Documents
d/d 40-144-5: Documents/Diary
...
d/d 50-144-1: Old_Phone_Backup
...
-/d * 220-144-6: temp_mft
-/r * 221-128-1: temp_mft/f_1.txt
-/r * 222-128-1: temp_mft/f_2.txt
-/r * 223-128-1: temp_mft/f_3.txt
...
```

The allocated tree reads like a college student's laptop: a six-entry diary, WhatsApp exports with Mom and friends, DCIM photos, voice notes, music, videos, side-hustle projects. The entries with a leading `-` and a `*` are deleted, and one of them is a whole directory, `temp_mft`, holding 300 deleted files `f_1.txt` through `f_300.txt`. That is the image's most obvious target.

Before touching it we recovered all allocated files with `tsk_recover -a -o 128` (155 files) and ran a keyword triage over them:

```console
grep -rin "nickname\|called\|childhood\|as a kid\|pet name\|NVR{" recovered_alloc/
```

The only promising hits were in `Documents/Diary/entry_2024-11-28.txt`, which hands out three nicknames:

```text
Sarah was teasing Chloe mercilessly about how Chloe used to insist everyone call her
'Lulu' in middle school because she thought it sounded like a chic French fashion designer.
Then Marcus got roasted because Coach Miller used to yell 'C'mon Chipmunk!' during soccer
practice since Marcus would hoard snacks in his hoodie pocket like a chipmunk.
Sarah tried reminding everyone that our summer camp counselor once gave me the nickname
'Sunflower' because of that giant yellow bucket hat I refused to take off in 2018.
But honestly, that never stuck for more than three days.
```

Two of the nicknames belong to other people, and the one attached to the diarist is explicitly described as never having stuck. The diary is planted misdirection.

### Ruling out the rest of the file layer

We checked each medium rather than assuming. On the photos, exiftool shows fake iPhone EXIF and a placeholder marker, the same on all 25 images:

```console
$ exiftool Pictures/Memories/birthday_cake_celebration.jpg
...
Camera Model Name               : iPhone 13
...
User Comment                    : Picsum ID: 312
```

`Picsum ID` means the picture came from picsum.photos, a placeholder image service, so the photos carry no real content. Spectrograms of the 11 MP3s show the three voice notes are byte-different re-encodes of one 35-second near-silent hum, and the eight music tracks are re-encodes of the same 50-second hum. The four videos are 10 to 14 second renders of solid-color frames with a title overlay, and tesseract OCR over all 1152 extracted frames returned only the four titles and the REC/frame counters. The 16 PDFs are three-to-four line matplotlib mocks, the `freshman_essay_*.docx` inside `old_project_archive.zip` are repeated ASCII padding with no zip structure, the `asset_pack_graphic_*.png` are random bytes, and the Kaggle CSV is 2999 rows of noise.

The NTFS side channels were empty too. The `$LogFile` (6.7 MB dumped via `icat -o 128 challenge.E01 2`) holds 751 MFT record images, but strings over it show only current filenames and the empty `f_N` records, no file content. No user file has an alternate data stream, and the TxF log containers are zeros end to end.

### temp_mft recovers as nothing

So back to the 300 deleted files. Plain `icat` on one of them:

```console
$ icat -o 128 challenge.E01 221 | wc -c
0
```

`istat` on the same inode explains why:

```console
$ istat -o 128 challenge.E01 221
...
Not Allocated File
...
$FILE_NAME Attribute Values:
...
Name: f_1.txt
Parent MFT Entry: 220  Sequence: 1
Allocated Size: 0    Actual Size: 0
...
Type: $DATA (128-1)   Name: N/A   Resident   size: 0
```

Running `istat` over all 300 inodes (221 through 520, all with parent 220) shows the same three attributes every time, and the `$DATA` is resident with size 0. Resident means the content would live inside the MFT record itself, where NTFS keeps small files, and size 0 means there is nothing there. Since the folder name `temp_mft` hints at MFT trickery, we dumped `$MFT` (`icat -o 128 challenge.E01 0 > mft.bin`) and walked every attribute of the 300 records directly. No slack, no extra attributes, no hidden resident data. The 300 files are noise designed to look like the puzzle.

### A deleted SAM hive in unallocated space

With the file layer exhausted, the remaining recovery surface is unallocated clusters. NTFS does not wipe a cluster when a file is deleted, so files deleted before the acquisition survive there until something overwrites them. `blkls` extracts exactly that surface, and the very first bytes of its output are structured:

```console
$ blkls -o 128 challenge.E01 | xxd -l 96
00000000: 7265 6766 3900 0000 3900 0000 0000 0000  regf9...9.......
00000010: 0000 0000 0100 0000 0500 0000 0000 0000  ................
00000020: 0100 0000 2000 0000 0090 0000 0100 0000  .... ...........
00000030: 5c00 5300 7900 7300 7400 6500 6d00 5200  \.S.y.s.t.e.m.R.
00000040: 6f00 6f00 7400 5c00 5300 7900 7300 7400  o.o.t.\.S.y.s.t.
00000050: 6500 6d00 3300 3200 5c00 4300 6f00 6e00  e.m.3.2.\.C.o.n.
```

The first four bytes spell `regf`, the magic of a Windows registry hive file, and the UTF-16 string at offset 0x30 is the hive's original path, `\SystemRoot\System32\Config\SAM`. That identifies it as the SAM hive, Windows' local account database, deleted before the image was taken and sitting in freed clusters. Registry hives are stored in 4096-byte `hbin` blocks, so we carved the 4096-byte header plus the hbin chain it declares (36 864 bytes) into a standalone file and worked on that copy.

ASCII `strings` over the carved hive shows only template accounts and group descriptions, `Administrator`, `Guest`, `defaultuser0`, `WDAGUtilityAccount`, `IIS_IUSRS`. Registry string values are stored as UTF-16LE, so the search has to be UTF-16 too:

```python
data = open('SAM_carved.bin', 'rb').read()
for kw in ['nickname', 'childhood']:
    pat = kw.encode('utf-16-le')
    i = data.find(pat)
    while i != -1:
        print(kw, hex(i))
        i = data.find(pat, i + 1)
```

```console
$ python3 search.py
nickname 0x7472
childhood 0x745e
```

Both hits sit just past a UTF-16 `mnhut`, which is not one of the template accounts, so it is the machine's real user. Decoding that region as UTF-16LE gives the account's data, and inside it this blob:

```json
{"version":1,"questions":[{"question":"What was your childhood nickname?","answer":"kieu_thy"},{"question":"What is the name of the city where you were born?","answer":"tien giang"},{"question":"What was your first pet's name?","answer":"milo"}]}}]}
```

The trailing `}]}` after the JSON's closing brace is registry heap junk, not part of the value. Windows stores the answers to the security questions picked when creating a local account in the SAM hive, attached to the account. The first question here is the challenge's exact question, what everyone used to call her as a kid, and its answer is the nickname we need. The other two entries corroborate it as real personal data rather than another planted decoy: a birthplace of "tien giang" (Tiền Giang, a Vietnamese province) and a first pet "milo", next to a Vietnamese given name, Kiều Thy. The diary now reads as consistent misdirection too, since its own text says the Sunflower nickname never stuck.

## Flag capture

The security answer is already lowercase with underscores, the format the description asked for, so it drops straight into the flag format:

```text
NVR{kieu_thy}
```
