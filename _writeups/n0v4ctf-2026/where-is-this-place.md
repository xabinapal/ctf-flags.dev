---
title: Where is this place
challenge_type: Misc
difficulty: medium
author: NMinhCR7
writeup_author: "@xabito"
competition: n0v4ctf-2026
summary: |-
  From the state where Hollywood located
connections: []
attachments:
  - title: chall.png
    url: /assets/files/n0v4ctf-2026/where-is-this-place/chall.png
---

## Recon

We have one attachment, `chall.png`, and a one-line description: "From the state where Hollywood located." Hollywood's home state pins the region to California without naming a city, so the picture has to supply the rest.

![The handout: a missed penalty photographed from behind the goal](/assets/files/n0v4ctf-2026/where-is-this-place/chall.png)

### File triage

The first step on any image challenge is checking what the file actually is, because the extension does not prove the format:

```console
$ file chall.png
chall.png: RIFF (little-endian) data, Web/P image, VP8 encoding, 2560x1440, Scaling: [none]x[none], YUV color, decoders should clamp
```

`chall.png` is a WebP (RIFF/VP8) with a .png extension, 2560x1440. Some tools refuse to open a WebP named `.png`, so the mismatch matters for every later step. Next, metadata:

```console
$ exiftool chall.png
File Type                       : WEBP
File Type Extension             : webp
MIME Type                       : image/webp
VP8 Version                     : 0 (bicubic reconstruction, normal loop)
Image Width                     : 2560
Image Height                    : 1440
Image Size                      : 2560x1440
Megapixels                      : 3.7
```

That is essentially the whole output (the rows we trimmed are the tool's own version line, two zero-value scale rows, and the file name, size, permissions and filesystem dates from our own copy). Every tag is structural: no camera make, no capture timestamp, no GPS, no XMP. We also ruled out data appended after the image by comparing the file length with the payload length declared in the RIFF header:

```console
$ python3 -c "import struct; d=open('chall.png','rb').read(); s=struct.unpack('<I',d[4:8])[0]; print('file size', len(d), '| RIFF payload ends at', 8+s, '| trailing bytes', len(d)-8-s)"
file size 1010594 | RIFF payload ends at 1010594 | trailing bytes 0
```

The header says the payload ends exactly where the file ends, so there is no hidden trailer either. Metadata offers nothing, so the answer has to come from the pixels.

### Reading the photo

The frame is shot from behind the goal. A goalkeeper in a dark kit dives to his left while the ball sails over the crossbar, and a dejected player in an all-blue kit with number 10 walks away with his head down. The pitch-side hoardings read Fujifilm, JVC, Canon, Philips, Opel, MasterCard, Snickers, Gillette, Chevrolet, Coca-Cola, Energizer and McDonald's.

Three clues come out of that. First, the kick was missed and it mattered, since a player is walking away dejected rather than celebrating. Second, the all-blue number 10 is Italy's kit, and in the mid-90s Italy's number 10 was Roberto Baggio. Third, that twelve-brand hoarding lineup is the sponsor set of the 1994 FIFA World Cup, which dates the match. An Italian number 10 missing a decisive kick at a World Cup points at the most famous miss in the country's football history: Baggio's final shootout attempt against Brazil on July 17, 1994, the kick that went over the bar and handed Brazil the title.

That is still a hypothesis built from one photo, so we ran the image through reverse image search. The matches were agency photographs of the same moment, and their captions spell out both the event and the venue: Getty/EMPICS captions read "Soccer - 1994 FIFA World Cup - Final - Brazil v Italy - Rose Bowl, Pasadena", and ISI Photos captions date the frame "July 17, 1994 in Pasadena, California". The agencies' record agrees with the hypothesis on every point, the 1994 final between Brazil and Italy, and it names the place: the Rose Bowl in Pasadena. Pasadena is in California, which also matches the Hollywood pointer in the description.

## Flag capture

"Where is this place" still leaves the wording of the answer open: stadium, city, or something else. We let the platform arbitrate, starting with the venue: `NVR{rose_bowl}` was rejected. The city came next, spelled and capitalized the way the agency captions print it, and the platform accepted it:

```text
NVR{Pasadena}
```
