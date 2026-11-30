---
title: "'X' 'X' 'X'"
challenge_type: Misc
difficulty: medium
author: ZaborAn
writeup_author: "@xabito"
competition: n0v4ctf-2026
summary: |-
  After a rough breakup, a guy going by 1HeartbrokenGuy has been pouring his emotions out on social media. Track him down and find out which song he plays on repeat every night.

  Flag Format: NVR{SONG_TITLE_IN_CAPITAL_LETTERS}
connections: []
attachments: []
---

## Recon

The challenge ships with no files and no link. The description gives one lead, the handle `1HeartbrokenGuy`, and the title names the platform: `'X' 'X' 'X'` means X. The leading `1` in the handle hints at a numbered series of accounts, so numbered variants would be the fallback if this profile came up short.

### Reading the profile

We opened `https://x.com/1HeartbrokenGuy`. The bio reads "2 AM thoughts and sad songs. Still trying to move on." and the timeline is a breakup diary: a rain-soaked street photo that geolocates to Đà Lạt from its Vietnamese shop signage, an image quote in Chinese about a one-sided relationship, and a mirror selfie. None of these name a song.

Two posts carry the actual material:

- Status `2126028216259531181` holds eight square thumbnails that look like album covers. Read as a set, they are his sad-songs playlist, which makes them the candidate pool for the song the challenge asks about.
- Status `2125926900367593692` is plain text, "I miss you".

### Saving each cover separately

Eight covers inside one post are awkward to search, so before touching any search engine we saved each thumbnail as its own image. That matters for the next step, because reverse image search matches a single clean cover far better than a grid of covers.

## Exploitation

### Searching the covers

We ran each saved cover through reverse image search. Google Lens and Bing rejected the image submissions, while Yandex Images accepted them, so the matches below are all from Yandex. Three covers came back with usable matches:

- Cover 2 shows a view of Earth with a pair of yellow lips. Yandex matched it to Clean Bandit ft. Julia Michaels, "I Miss You".
- Cover 3 matched "Liệm" by RPT MCK, a Vietnamese release, which is consistent with the Vietnamese signage in the rain photo.
- Cover 8 matched Lana Del Rey artwork from her Norman Fucking Rockwell era.

The remaining five also resolved to sad songs, but nothing on the account points at any of them in particular.

### Picking the one song

Eight identified songs, one flag, so the account itself has to single one out. The plain-text post "I miss you" matches cover 2's title word for word, and it is the only post whose text matches any of the eight cover titles. A song he posts about in exactly those words is the one he plays on repeat: "I Miss You" by Clean Bandit ft. Julia Michaels.

The title's three quoted letters are the three words of "I miss you", each word redacted to an X.

## Flag capture

The format asks for the song title in capital letters, and this CTF accepted literal spaces inside the braces.

```text
NVR{I MISS YOU}
```
