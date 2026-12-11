# Original ambient soundtrack + SFX for the explainer (deterministic). Writes soundtrack.wav
import numpy as np, wave
SR = 48000; DUR = 152.0; N = int(SR * DUR)
t = np.arange(N) / SR
rng = np.random.default_rng(7)
L = np.zeros(N); Rr = np.zeros(N)

def onepole(x, a):  # simple lowpass
    y = np.empty_like(x); acc = 0.0
    for i in range(0, len(x), 4096):
        seg = x[i:i+4096]
        out = np.empty_like(seg)
        for j, v in enumerate(seg):
            acc += a * (v - acc); out[j] = acc
        y[i:i+4096] = out
    return y

def env_ar(n, a, r):
    e = np.ones(n); na = int(a*SR); nr = int(r*SR)
    if na: e[:na] = np.linspace(0, 1, na)
    if nr: e[-nr:] *= np.linspace(1, 0, nr)
    return e

def add(sig, start, gain=1.0, pan=0.0):
    s = int(start * SR); e = min(N, s + len(sig)); sig = sig[:e-s] * gain
    L[s:e] += sig * np.sqrt(0.5 * (1 - pan)); Rr[s:e] += sig * np.sqrt(0.5 * (1 + pan))

note = lambda m: 440 * 2 ** ((m - 69) / 12)
# ── pad: chord progression, 8s per chord
prog = [[57, 60, 64, 69], [53, 57, 60, 65], [48, 55, 60, 64], [55, 59, 62, 67]]      # Am F C G
dark = [[50, 53, 57, 62], [46, 50, 53, 58], [52, 56, 59, 64], [50, 53, 57, 62]]      # Dm Bb E Dm (threats)
step = 8.0
for k in range(int(DUR / step) + 1):
    st = k * step
    ch = dark[k % 4] if 26 <= st < 46 else prog[k % 4]
    n = int((step + 3) * SR); tt = np.arange(n) / SR
    sig = np.zeros(n)
    for m in ch:
        f = note(m)
        for det in (-0.12, 0.0, 0.13):
            ph = rng.uniform(0, 6.28)
            sig += np.sin(2*np.pi*f*(1+det/100)*tt + ph) + 0.35*np.sin(2*np.pi*2*f*(1+det/100)*tt + ph) + 0.12*np.sin(2*np.pi*3*f*tt)
    sig *= env_ar(n, 2.5, 3.0) * (1 + 0.15*np.sin(2*np.pi*0.2*tt))
    add(sig / 24, st, 0.55, pan=0.25 if k % 2 else -0.25)
# bass notes
for k in range(int(DUR / step) + 1):
    st = k * step
    ch = dark[k % 4] if 26 <= st < 46 else prog[k % 4]
    n = int((step + 1) * SR); tt = np.arange(n) / SR
    b = np.sin(2*np.pi*note(ch[0]-12)*tt) * env_ar(n, 0.8, 1.5)
    add(b, st, 0.16)
# ── soft pulse (100 bpm) from 11s to 146s, muted in intro/outro tails
beat = 60/100
kick_n = int(0.45*SR); kt = np.arange(kick_n)/SR
kick = np.sin(2*np.pi*(48 + 70*np.exp(-kt*28))*kt) * np.exp(-kt*7)
hat = rng.standard_normal(int(0.05*SR)); hat = np.diff(np.concatenate([[0], hat])) * np.exp(-np.arange(len(hat))/SR*90)
b = 11.0; i = 0
while b < 146:
    g = 0.42 if not (26 < b < 46) else 0.5
    add(kick, b, g)
    add(hat, b + beat/2, 0.05, pan=0.3)
    if i % 2: add(hat, b + beat*0.75, 0.03, pan=-0.3)
    b += beat; i += 1
# ── whooshes into every cut
cuts = [11, 27, 47, 64, 79, 95, 108, 122, 136]
for c in cuts:
    n = int(1.4*SR); x = rng.standard_normal(n)
    e = np.linspace(0, 1, n) ** 3; e[-int(.08*SR):] *= np.linspace(1, 0, int(.08*SR))
    y = onepole(x * e, 0.05) + 0.3*onepole(x*e, 0.25)
    add(y, c - 1.32, 0.5)
    # impact
    n2 = int(1.6*SR); tt = np.arange(n2)/SR
    add(np.sin(2*np.pi*(40 + 30*np.exp(-tt*10))*tt) * np.exp(-tt*3), c, 0.35)
# ── pings (UI pops)
def ping(at, f=1318.5, g=0.12, pan=0.0):
    n = int(0.9*SR); tt = np.arange(n)/SR
    s = (np.sin(2*np.pi*f*tt) + 0.4*np.sin(2*np.pi*f*2.01*tt)) * np.exp(-tt*6) * env_ar(n, 0.004, 0)
    add(s, at, g, pan)
for i in range(6): ping(11 + 1.1 + i*.32, note(84 + [0, 3, 7, 10, 12, 15][i]), .07, -.5 + i*.2)    # tiles
for s in [47, 64, 79, 95, 108, 122]: ping(s + .5, note(88), .1)                                    # habit cards
for i, a in enumerate([3.4, 7.3, 9.6, 11.9]): ping(27 + a, note(64 + i), .12)                       # threat tags (low)
for i in range(4): ping(79 + 6.6 + i*.7, note(72), .1, .4)                                        # phishing flags
for i in range(6): ping(136 + 2.0 + i*.55, note(76 + [0, 2, 4, 7, 9, 12][i]), .09, .3)            # checklist
for a in [56.9, 76.3]: ping(a, note(91), .12)                                                     # success moments
for a in [104.4]: ping(a, note(91), .1)
# typing clicks (passwords)
for k in range(6): ping(47 + 1.8 + k*0.2, 3000, .03)
for k in range(28): ping(47 + 5.8 + k*0.125, 3200, .025)
# big shimmer on titles
for at in [5.6, 145.6]:
    n = int(5*SR); tt = np.arange(n)/SR; s = np.zeros(n)
    for m in [81, 84, 88, 91, 93]: s += np.sin(2*np.pi*note(m)*tt + rng.uniform(0, 6)) * np.exp(-tt*0.8)
    add(s * env_ar(n, 0.02, 1.5) / 5, at, 0.18)
# ── master: fades, normalise, soft clip
fade = np.ones(N); fi = int(1.5*SR); fo = int(4*SR)
fade[:fi] = np.linspace(0, 1, fi); fade[-fo:] = np.linspace(1, 0, fo) ** 1.5
L *= fade; Rr *= fade
m = max(np.abs(L).max(), np.abs(Rr).max())
L = np.tanh(L / m * 1.1) * 0.8; Rr = np.tanh(Rr / m * 1.1) * 0.8
out = (np.stack([L, Rr], 1) * 32767).astype(np.int16)
with wave.open('soundtrack.wav', 'wb') as w:
    w.setnchannels(2); w.setsampwidth(2); w.setframerate(SR); w.writeframes(out.tobytes())
print('ok')
