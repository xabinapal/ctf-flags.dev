---
title: Assistant Alice
challenge_type: Forensics
difficulty: medium
author: zeroD
writeup_author: "@xabito"
competition: n0v4ctf-2026
summary: |-
  The IT department has just received an urgent support request from Alice. While rushing to search for and download software in preparation for a disciplinary committee meeting, she accidentally ran an application from an unknown source. As a result, all the documents on her computer were modified with the .7kocup extension.

  Her most critical piece of evidence, the file clip_rieng_voi_truong_phong.txt, is currently buried under a completely different name. Analyze Alice's disk, investigate how the incident unfolded, and recover the contents of this file. The flag is located inside the original file.
attachments:
  - title: alice.7z
    url: /assets/files/n0v4ctf-2026/assistant-alice/alice.7z
    unavailable: true
---

## Recon

Alice's machine arrives as `alice.7z`, and the challenge description gives the story with it: while rushing to prepare for a disciplinary committee meeting, Alice ran software from an unknown source, and every document on her machine was modified with the `.7kocup` extension. Her most critical piece of evidence, `clip_rieng_voi_truong_phong.txt`, is now buried under a completely different name, and the flag is located inside the original file. The work splits into two parts, reconstructing what the incident actually did to the disk, and working out which renamed file is the evidence file so its contents can be read.

### From VMDK to a raw image

We unpacked the archive, verified the disk, and converted it to raw so the Sleuth Kit tools could work on it:

```text
$ 7zz x alice.7z
Everything is Ok
$ qemu-img convert -f vmdk -O raw alice.vmdk alice.raw
```

Unpacking the 10.7 GB archive yields a single `alice.vmdk`: a VMware streamOptimized disk with a 50 GiB virtual size and about 10.9 GiB of real data, which `qemu-img` reads and converts to raw without complaint. Then `mmls alice.raw` printed a standard MBR layout, a System Reserved partition at sector 2048 and the NTFS volume at sector 104448, so from here on every Sleuth Kit command takes `-o 104448`.

### What the .7kocup files actually are

`fls -o 104448 -r -p alice.raw` walks the whole volume and gave 157,783 entries. Inside `Users/Alice/Desktop/Documents` sit twenty folders, `folder_00` through `folder_19`, each packed with files named like `28000406212D3A031A252811171D28233A1D0922330617.7kocup`, uppercase hex with the extension appended, 4,000 files in total.

We pulled the first bytes of every one of those files with `icat`. Each one is a single line under 100 bytes, a plaintext `NVR{...}` string of two to four words from a fixed dictionary (`stone`, `eagle`, `thunder`, and the like). Nothing on the disk is encrypted. That also rules out finding the evidence file by its contents, because a full-image census of `NVR{` strings counted 2,753 distinct ones.

### Where the usual evidence went

The first place to look for old-name to new-name pairs is the USN journal, the NTFS log that records rename events. Its MFT entry is gone, the journal was deleted outright. The `$LogFile`, 64 MB and circular, holds zero traces of the Documents tree. `System Volume Information` contains only tracking databases, no volume shadow copies.

Two artifacts explain those gaps. `ConsoleHost_history.txt`, the PowerShell command history, recovered with `icat`, contains two loops of 50,000 and 100,000 create/rename/delete cycles over temp files, commented in Vietnamese, which is the standard way to flood a USN journal until it rolls out of existence. A prefetch entry for `VSSADMIN.EXE` shows the shadow-copy administration tool ran as well.

We also carved the `$I30` directory-index slack of all twenty folders looking for a leftover original filename, and searched the carved results for `clip`, `rieng` and `truong`. No hits. The rename mapping has to be rebuilt from artifacts the cleanup could not reach.

### The timeline the MFT still keeps

Renaming a file in place keeps its MFT record, so the Master File Table, NTFS's per-file bookkeeping database, still holds the history of all 4,000 files. We dumped it with `icat -o 104448 alice.raw 0` and parsed each 1 KiB record in a small script: swap the fixup values back in (NTFS parks two backup bytes at each 512-byte sector boundary and they must be restored before parsing), walk the attributes, and read the `$STANDARD_INFORMATION` block, which is four 8-byte FILETIMEs:

```python
si_create, si_modify, si_mftmod, si_access = struct.unpack_from("<4Q", data, 0)
```

The timestamps line up into a clean incident timeline:

- 2026-07-15 15:37 UTC, all 4,000 documents created in one burst.
- 2026-07-16 08:32 to 08:33 UTC, the MFT records of all 4,000 files modified, the in-place rename.
- 2026-07-16 16:08 UTC, the image was exported.

A subset of the files also carries access times from 08:25 to 08:30 on the 16th, minutes before the rename. Something opened those files that morning, and whatever produced those access times is the trail we follow.

### Finding the original folder

We scanned the whole raw image for the original filename in both ASCII and UTF-16LE, in 256 MiB chunks with a 4 KiB overlap so a string straddling a chunk boundary cannot escape:

```python
pats = {
    "clip_utf16": "clip_rieng".encode("utf-16-le"),
    "clip_ascii": b"clip_rieng",
}
```

The scan produced 344 hits, and grouping each hit by the bytes around it leaves exactly two distinct contexts:

```text
ascii  0xfabf59f   ...ECB32AF3-...\{ThisPCDesktopFolder}\Documents\folder_10\clip_rieng_voi_truong_phong.txt
utf16  0x131181d3  :2026071620260717: Alice@file:///C:/Users/Alice/Desktop/Documents/folder_10/clip_rieng_voi_truong_phong.txt
```

We ran `ifind -o 104448 -d <cluster>` on the clusters holding those hits. The ASCII context belongs to `ActivitiesCache.db-wal`, the write-ahead log of `ActivitiesCache.db`, Windows Timeline's per-user activity database. The UTF-16 context belongs to Edge's web cache, the ESE database `WebCacheV01.dat` (Extensible Storage Engine, the Jet format Edge and Explorer use for their caches) and its transaction log `V0100005.log`. Both point at `folder_10`, MFT record 110829.

### Rebuilding the rename mapping

Filtering the parsed MFT for records whose `$FILE_NAME` parent is 110829 gives the 206 entries of folder_10, and their access times split cleanly: 15 files were accessed between 08:25 and 08:30 on 2026-07-16, while the other 191 still carry their creation-day access times. Those 15 are the files opened that morning, and one of them is the renamed evidence file.

The 512 KB `V0100005.log` survived the cleanup with Edge's visit records, UTF-16LE rows reading `Visited: Alice@file:///C:/Users/Alice/Desktop/Documents/folder_10/<name>.txt`, each followed a short distance later by its own visit FILETIME, the 64-bit Windows timestamp. We extracted the rows in raw log order, which is insertion order, with a regex over the UTF-16 code units:

```python
pat = re.compile(rb'(?:V\x00i\x00s\x00i\x00t\x00e\x00d\x00:\x00 \x00)(?:[\x20-\x7e]\x00){8,}')
```

and decoded each timestamp as `datetime(1601, 1, 1) + timedelta(microseconds=ft / 10)`. Pairing each visit with the access-time update on the matching MFT record:

| visited file                  | ESE visit time (UTC) | NTFS access time (UTC) | MFT ref |
| ----------------------------- | -------------------- | ---------------------- | ------- |
| bang_luong_ke_toan_24_02_2025 | 08:29:27.330544      | 08:29:27.751246        | 117764  |
| backup_monthly                | 08:29:31.773414      | 08:29:32.653102        | 117122  |
| checklist_approved_archive    | 08:29:36.004918      | 08:29:36.768156        | 116338  |

Ten more rows follow the same shape, `cong_van_ke_toan_28_02`, `de_xuat_hop`, `ghi_chu_du_an`, `monthly_version`, `thong_bao_thu_ky_2018`, `vendor_temp_proposal`, `thong_bao_giam_doc_2021`, `cong_van_hop`, `de_xuat_nha_cung_cap_2020` and `chi_phi_hop_2020`, every ESE visit landing 0.18 to 0.88 s before its NTFS access update, in strict order. Thirteen of the fifteen accessed files are accounted for, which leaves exactly two with no visit record: MFT ref 118521, accessed at 08:25:07.017738, and ref 120613, accessed at 08:28:00.640858. One of the two is the evidence file.

The tiebreak comes from the second scan context. The `:2026071620260717:` string is a compact visit record, Edge's aggregate form that packs the first and last visit dates together with the URL. The bytes near that record in the log decode to two FILETIMEs, 2026-07-16 08:25:06.757472 and 08:25:06.773242, so the evidence file was visited at 08:25:06. Ref 118521, accessed at 08:25:07.017738, follows 0.24 to 0.26 s later, the same lag the thirteen calibrated pairs show. Ref 120613 at 08:28:00 matches nothing nearby and is an unlogged visit. The evidence file is MFT record 118521.

### Pulling the file out

```text
icat -o 104448 alice.raw 118521 > evidence_file.txt
```

The record describes a file named `39091B1F1B280C17012305131D061B2E1707002A3D3A02072B3402.7kocup` inside folder_10, created 2026-07-15 15:37:36 UTC in the decoy burst, its MFT record modified at 08:33:02 on the 16th when the rename rewrote it, and last accessed at 08:25:07 when Alice opened it minutes before everything got renamed. Its real size is 23 bytes.

## Flag capture

```text
$ cat evidence_file.txt
NVR{matrix_eagle_pixel}
```
