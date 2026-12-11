# Data Protection — Cyber Security for Everyone (3D motion graphics)

A 2½-minute (152 s, 1920×1080, 30 fps) fully animated 3D explainer, built with Three.js
(bloom, glass/metal materials, particles) and rendered frame-by-frame in headless Chromium.

## Storyboard
| Time | Scene |
|---|---|
| 0:00 | Intro: a particle globe assembles, a shield draws around it |
| 0:11 | Your digital life: phone, data tiles, data streaming to the cloud |
| 0:27 | The threats: phishing, malware, weak passwords, data breaches |
| 0:47 | Habit 1: strong, unique passwords + password manager |
| 1:04 | Habit 2: two-factor authentication (stolen password gets blocked) |
| 1:19 | Habit 3: spotting phishing (red flags on a fake email) |
| 1:35 | Habit 4: updates patch the holes in the wall |
| 1:48 | Habit 5: 3-2-1 backups beat ransomware |
| 2:02 | Habit 6: encryption, https and public Wi-Fi |
| 2:16 | Recap checklist and outro |

## Build
```bash
npm install                          # three + fonts
node render.mjs frames 30            # renders frames/f00000.jpg … (resumable; optional: from to step)
python3 soundtrack.py                # synthesizes soundtrack.wav
ffmpeg -framerate 30 -i frames/f%05d.jpg -i soundtrack.wav -c:v libx264 -crf 18 -preset slow \
  -pix_fmt yuv420p -c:a aac -b:a 192k -shortest -movflags +faststart data-protection-explainer.mp4
```
Preview a single moment in a browser: serve this folder and open `index.html?t=52` (or `?play` for real-time playback).
