// Data Protection — Cyber Security for Everyone
// A deterministic 3D motion-graphics explainer. window.renderAt(t) draws the frame at time t (seconds).
import * as THREE from 'three';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { OutputPass } from 'three/addons/postprocessing/OutputPass.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { RoundedBoxGeometry } from 'three/addons/geometries/RoundedBoxGeometry.js';

// ───────────────────────────────────────────── basics
const W = 1920, H = 1080, FOV = 40;
const DURATION = 152;

const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
const lerp = (a, b, t) => a + (b - a) * t;
const range = (t, a, b) => clamp((t - a) / (b - a));
const easeIO = t => (t < .5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
const easeOut = t => 1 - Math.pow(1 - t, 3);
const easeIn = t => t * t * t;
const easeBack = t => { const c1 = 1.70158, c3 = c1 + 1; return 1 + c3 * Math.pow(t - 1, 3) + c1 * Math.pow(t - 1, 2); };
const env = (t, a, b, fi = .5, fo = .5) => Math.min(easeOut(range(t, a, a + fi)), 1 - easeIn(range(t, b - fo, b)));
const pulse = (t, at, w = .35) => Math.max(0, 1 - Math.abs(t - at) / w);
const hash = (a, b = 0) => { const s = Math.sin(a * 12.9898 + b * 78.233) * 43758.5453; return s - Math.floor(s); };
function mulberry32(a) { return function () { a |= 0; a = a + 0x6D2B79F5 | 0; let t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; }; }
const rnd = mulberry32(20261211);
const R = (a = 0, b = 1) => a + (b - a) * rnd();

const COL = {
  cyan: 0x22d3ee, blue: 0x3b82f6, violet: 0x8b5cf6, red: 0xff3355, green: 0x34d399, amber: 0xfbbf24, white: 0xe8f3ff,
};
const CSS = { cyan: '#22d3ee', blue: '#60a5fa', violet: '#a78bfa', red: '#ff3b62', green: '#34d399', amber: '#fbbf24', white: '#e8f3ff', dim: '#8fb3cc' };
const glow = (hex, k) => new THREE.Color(hex).multiplyScalar(k);

// ───────────────────────────────────────────── renderer
const renderer = new THREE.WebGLRenderer({ antialias: false, preserveDrawingBuffer: true, powerPreference: 'high-performance' });
renderer.setPixelRatio(1);
renderer.setSize(W, H);
renderer.toneMapping = THREE.ACESFilmicToneMapping;
renderer.toneMappingExposure = 1.05;
document.getElementById('stage').appendChild(renderer.domElement);

const scene = new THREE.Scene();
scene.fog = new THREE.FogExp2(0x030712, 0.022);
const pmrem = new THREE.PMREMGenerator(renderer);
scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
scene.environmentIntensity = 0.45;

const camera = new THREE.PerspectiveCamera(FOV, W / H, 0.1, 300);
const PIX_SCALE = H / (2 * Math.tan(THREE.MathUtils.degToRad(FOV / 2)));

const rt = new THREE.WebGLRenderTarget(W, H, { type: THREE.HalfFloatType, samples: 4 });
const composer = new EffectComposer(renderer, rt);
composer.setPixelRatio(1);
composer.setSize(W, H);
composer.addPass(new RenderPass(scene, camera));
const bloom = new UnrealBloomPass(new THREE.Vector2(W, H), 0.85, 0.55, 0.78);
composer.addPass(bloom);
composer.addPass(new OutputPass());

// fonts must be ready before any canvas texture is drawn
await Promise.all(['300', '400', '500', '600', '700', '800', '900'].map(w => document.fonts.load(`${w} 40px Inter`)).concat([document.fonts.load('500 40px Mono'), document.fonts.load('700 40px Mono')]));

// lights
scene.add(new THREE.HemisphereLight(0x7aa2ff, 0x05060f, 0.7));
const key = new THREE.DirectionalLight(0xffffff, 2.2); key.position.set(5, 8, 7); scene.add(key);
const rimC = new THREE.PointLight(COL.cyan, 60, 40, 1.6); rimC.position.set(-7, 3, 4); scene.add(rimC);
const rimV = new THREE.PointLight(COL.violet, 60, 40, 1.6); rimV.position.set(7, -2, 3); scene.add(rimV);

// ───────────────────────────────────────────── shared textures & materials
function makeGlowTex() {
  const c = document.createElement('canvas'); c.width = c.height = 128;
  const g = c.getContext('2d');
  const gr = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  gr.addColorStop(0, 'rgba(255,255,255,1)'); gr.addColorStop(.18, 'rgba(255,255,255,.85)');
  gr.addColorStop(.42, 'rgba(255,255,255,.22)'); gr.addColorStop(1, 'rgba(255,255,255,0)');
  g.fillStyle = gr; g.fillRect(0, 0, 128, 128);
  const t = new THREE.CanvasTexture(c); return t;
}
const glowTex = makeGlowTex();

const glassMat = new THREE.MeshPhysicalMaterial({ color: 0x0a1426, metalness: 0.35, roughness: 0.18, clearcoat: 1, clearcoatRoughness: 0.08, transparent: true, opacity: 0.92 });
const metalMat = new THREE.MeshPhysicalMaterial({ color: 0x1a2436, metalness: 0.9, roughness: 0.28, clearcoat: 1, clearcoatRoughness: 0.15 });
const darkMetal = new THREE.MeshPhysicalMaterial({ color: 0x0c1220, metalness: 0.75, roughness: 0.35, clearcoat: 0.6 });
const basicGlow = (hex, k = 2.5) => new THREE.MeshBasicMaterial({ color: glow(hex, k), toneMapped: true });

function fresnelMat(hex, { power = 2.2, intensity = 1.6, base = 0.04, opacity = 1 } = {}) {
  return new THREE.ShaderMaterial({
    uniforms: { uColor: { value: new THREE.Color(hex) }, uPower: { value: power }, uInt: { value: intensity }, uBase: { value: base }, uOpacity: { value: opacity }, uClipY: { value: 1e5 } },
    vertexShader: /* glsl */`varying vec3 vN; varying vec3 vV; varying vec3 vL;
      void main(){ vL = position; vec4 mv = modelViewMatrix*vec4(position,1.); vN = normalize(normalMatrix*normal); vV = normalize(-mv.xyz); gl_Position = projectionMatrix*mv; }`,
    fragmentShader: /* glsl */`uniform vec3 uColor; uniform float uPower,uInt,uBase,uOpacity,uClipY; varying vec3 vN; varying vec3 vV; varying vec3 vL;
      void main(){ if(vL.y > uClipY) discard; float f = pow(1.-abs(dot(normalize(vN),normalize(vV))), uPower);
        float edge = smoothstep(uClipY-0.25, uClipY, vL.y)*3.0;
        float a = (uBase + f*uInt + edge)*uOpacity; gl_FragColor = vec4(uColor*a, a); }`,
    transparent: true, blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide,
  });
}

// canvas texture helper
function canvasTex(w, h, fn) {
  const c = document.createElement('canvas'); c.width = w; c.height = h;
  const ctx = c.getContext('2d');
  const tex = new THREE.CanvasTexture(c); tex.colorSpace = THREE.SRGBColorSpace; tex.anisotropy = 8;
  const o = { c, ctx, tex, w, h, draw(f) { ctx.clearRect(0, 0, w, h); f(ctx, w, h); tex.needsUpdate = true; } };
  if (fn) o.draw(fn);
  return o;
}
function texPlane(ct, width, { intensity = 1, additive = false, opacity = 1 } = {}) {
  const h = width * ct.h / ct.w;
  const m = new THREE.MeshBasicMaterial({ map: ct.tex, transparent: true, depthWrite: false, opacity, side: THREE.DoubleSide,
    blending: additive ? THREE.AdditiveBlending : THREE.NormalBlending });
  m.color.setScalar(intensity);
  const mesh = new THREE.Mesh(new THREE.PlaneGeometry(width, h), m);
  mesh.userData.ct = ct;
  return mesh;
}

// ───────────────────────────────────────────── vector icons (drawn in a -50..50 box)
function icon(ctx, name, cx, cy, s, color, lw = 6, glowAmt = 18) {
  ctx.save(); ctx.translate(cx, cy); ctx.scale(s / 50, s / 50);
  ctx.strokeStyle = color; ctx.fillStyle = color; ctx.lineWidth = lw; ctx.lineCap = 'round'; ctx.lineJoin = 'round';
  ctx.shadowColor = color; ctx.shadowBlur = glowAmt;
  const b = () => ctx.beginPath(), st = () => ctx.stroke(), dot = (x, y, r) => { b(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.fill(); };
  const P = Math.PI;
  switch (name) {
    case 'photo': b(); ctx.roundRect(-40, -30, 80, 60, 10); st(); b(); ctx.moveTo(-34, 24); ctx.lineTo(-12, 0); ctx.lineTo(2, 14); ctx.lineTo(14, 2); ctx.lineTo(34, 24); st(); b(); ctx.arc(18, -12, 7, 0, 2 * P); st(); break;
    case 'chat': b(); ctx.roundRect(-40, -34, 80, 54, 14); st(); b(); ctx.moveTo(-18, 20); ctx.lineTo(-26, 36); ctx.lineTo(-2, 20); st(); dot(-16, -7, 5); dot(0, -7, 5); dot(16, -7, 5); break;
    case 'card': b(); ctx.roundRect(-42, -28, 84, 56, 8); st(); ctx.lineWidth = lw * 1.6; b(); ctx.moveTo(-42, -12); ctx.lineTo(42, -12); st(); ctx.lineWidth = lw; b(); ctx.roundRect(-30, 2, 18, 14, 3); st(); b(); ctx.moveTo(6, 16); ctx.lineTo(30, 16); st(); break;
    case 'heart': b(); ctx.moveTo(0, 32); ctx.bezierCurveTo(-52, -2, -30, -44, 0, -18); ctx.bezierCurveTo(30, -44, 52, -2, 0, 32); st(); b(); ctx.moveTo(-26, -2); ctx.lineTo(-10, -2); ctx.lineTo(-4, -13); ctx.lineTo(4, 9); ctx.lineTo(10, -2); ctx.lineTo(26, -2); st(); break;
    case 'pin': b(); ctx.moveTo(0, 42); ctx.bezierCurveTo(-38, 2, -32, -40, 0, -40); ctx.bezierCurveTo(32, -40, 38, 2, 0, 42); st(); b(); ctx.arc(0, -10, 11, 0, 2 * P); st(); break;
    case 'mail': b(); ctx.roundRect(-42, -28, 84, 56, 8); st(); b(); ctx.moveTo(-38, -22); ctx.lineTo(0, 6); ctx.lineTo(38, -22); st(); break;
    case 'lock': b(); ctx.roundRect(-30, -4, 60, 46, 9); st(); b(); ctx.moveTo(-18, -4); ctx.lineTo(-18, -18); ctx.arc(0, -18, 18, P, 0); ctx.lineTo(18, -4); st(); dot(0, 14, 6); b(); ctx.moveTo(0, 16); ctx.lineTo(0, 28); st(); break;
    case 'key': b(); ctx.arc(-22, 0, 16, 0, 2 * P); st(); b(); ctx.moveTo(-6, 0); ctx.lineTo(42, 0); ctx.moveTo(30, 0); ctx.lineTo(30, 15); ctx.moveTo(40, 0); ctx.lineTo(40, 11); st(); break;
    case 'phone': b(); ctx.roundRect(-24, -42, 48, 84, 10); st(); b(); ctx.moveTo(-7, 31); ctx.lineTo(7, 31); st(); break;
    case 'refresh': {
      b(); ctx.arc(0, 0, 30, 0.3 * P, 1.75 * P); st();
      const a = 1.75 * P, tx = 30 * Math.cos(a), ty = 30 * Math.sin(a), dx = -Math.sin(a), dy = Math.cos(a);
      b(); ctx.moveTo(tx + dx * 4, ty + dy * 4); ctx.lineTo(tx - dx * 12 - dy * 12, ty - dy * 12 + dx * 12); ctx.moveTo(tx + dx * 4, ty + dy * 4); ctx.lineTo(tx - dx * 12 + dy * 12, ty - dy * 12 - dx * 12); st();
      b(); ctx.moveTo(-8, 0); ctx.lineTo(-2, 8); ctx.lineTo(12, -8); st(); break;
    }
    case 'cloud': b(); ctx.moveTo(-26, 26); ctx.arc(-24, 8, 18, P * 0.55, P * 1.45); ctx.arc(0, -8, 24, P * 1.08, P * 1.95); ctx.arc(26, 8, 18, P * 1.5, P * 0.5); ctx.closePath(); st(); break;
    case 'cloudup': icon(ctx, 'cloud', 0, 0, 50, color, lw, 0); b(); ctx.moveTo(0, 18); ctx.lineTo(0, -4); ctx.moveTo(-9, 5); ctx.lineTo(0, -5); ctx.lineTo(9, 5); st(); break;
    case 'shield': b(); ctx.moveTo(0, -42); ctx.lineTo(34, -30); ctx.lineTo(34, 0); ctx.quadraticCurveTo(34, 28, 0, 44); ctx.quadraticCurveTo(-34, 28, -34, 0); ctx.lineTo(-34, -30); ctx.closePath(); st(); b(); ctx.moveTo(-14, 0); ctx.lineTo(-4, 12); ctx.lineTo(16, -12); st(); break;
    case 'warn': b(); ctx.moveTo(0, -38); ctx.lineTo(40, 34); ctx.lineTo(-40, 34); ctx.closePath(); st(); b(); ctx.moveTo(0, -10); ctx.lineTo(0, 12); st(); dot(0, 24, 4.5); break;
    case 'mailwarn': icon(ctx, 'mail', -6, 4, 40, color, lw * 1.25, 0); b(); ctx.arc(28, -24, 15, 0, 2 * P); st(); b(); ctx.moveTo(28, -32); ctx.lineTo(28, -24); st(); dot(28, -16, 3.5); break;
    case 'check': b(); ctx.moveTo(-28, 2); ctx.lineTo(-8, 22); ctx.lineTo(30, -20); st(); break;
    case 'x': b(); ctx.moveTo(-24, -24); ctx.lineTo(24, 24); ctx.moveTo(24, -24); ctx.lineTo(-24, 24); st(); break;
    case 'eye': b(); ctx.moveTo(-44, 0); ctx.quadraticCurveTo(0, -40, 44, 0); ctx.quadraticCurveTo(0, 40, -44, 0); st(); b(); ctx.arc(0, 0, 13, 0, 2 * P); st(); dot(0, 0, 5); break;
    case 'wifi': for (const r of [14, 30, 46]) { b(); ctx.arc(0, 26, r, 1.25 * P, 1.75 * P); st(); } dot(0, 26, 5); break;
    case 'user': b(); ctx.arc(0, -16, 16, 0, 2 * P); st(); b(); ctx.moveTo(-32, 38); ctx.quadraticCurveTo(-30, 4, 0, 4); ctx.quadraticCurveTo(30, 4, 32, 38); st(); break;
    case 'drive': b(); ctx.roundRect(-42, -20, 84, 40, 8); st(); dot(28, 0, 5); b(); ctx.moveTo(-30, 0); ctx.lineTo(6, 0); st(); break;
    case 'folder': b(); ctx.moveTo(-40, -26); ctx.lineTo(-12, -26); ctx.lineTo(-4, -16); ctx.lineTo(40, -16); ctx.lineTo(40, 28); ctx.lineTo(-40, 28); ctx.closePath(); st(); break;
    case 'bank': b(); ctx.moveTo(-42, -12); ctx.lineTo(0, -38); ctx.lineTo(42, -12); ctx.closePath(); st(); b(); for (const x of [-27, -9, 9, 27]) { ctx.moveTo(x, -4); ctx.lineTo(x, 22); } st(); b(); ctx.moveTo(-44, 32); ctx.lineTo(44, 32); st(); break;
    case 'bug': b(); ctx.ellipse(0, 6, 18, 24, 0, 0, 2 * P); st(); b(); ctx.arc(0, -22, 10, P, 0); st(); b(); for (const y of [-4, 8, 20]) { ctx.moveTo(-18, y); ctx.lineTo(-34, y - 6); ctx.moveTo(18, y); ctx.lineTo(34, y - 6); } st(); break;
  }
  ctx.restore();
}

function tileFace(ctx, w, h, name, color, { border = true, bg = true } = {}) {
  const r = w * 0.16, pad = 6;
  if (bg) {
    const g = ctx.createRadialGradient(w / 2, h * .35, 0, w / 2, h / 2, w * .75);
    g.addColorStop(0, hexA(color, .22)); g.addColorStop(1, hexA(color, .02));
    ctx.fillStyle = g; ctx.beginPath(); ctx.roundRect(pad, pad, w - 2 * pad, h - 2 * pad, r); ctx.fill();
  }
  if (border) { ctx.strokeStyle = hexA(color, .9); ctx.lineWidth = 5; ctx.shadowColor = color; ctx.shadowBlur = 16; ctx.beginPath(); ctx.roundRect(pad, pad, w - 2 * pad, h - 2 * pad, r); ctx.stroke(); ctx.shadowBlur = 0; }
  icon(ctx, name, w / 2, h / 2, w * 0.3, '#ffffff', 7, 0);
  icon(ctx, name, w / 2, h / 2, w * 0.3, color, 7, 22);
}
function hexA(css, a) { const n = parseInt(css.slice(1), 16); return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`; }

function makeTile(name, css, size = 1.1) {
  const g = new THREE.Group();
  const box = new THREE.Mesh(new RoundedBoxGeometry(size, size, 0.14, 4, 0.12), glassMat);
  g.add(box);
  const ct = canvasTex(256, 256, (c, w, h) => tileFace(c, w, h, name, css));
  const face = texPlane(ct, size * 0.98, { intensity: 1.7 }); face.position.z = 0.075; g.add(face);
  g.userData.face = face;
  return g;
}
function makeText(text, { font = '700 64px Inter', color = '#e8f3ff', width = 2, pad = 24, glowCol = null, intensity = 1.3 } = {}) {
  const m = document.createElement('canvas').getContext('2d'); m.font = font;
  const tw = Math.ceil(m.measureText(text).width) + pad * 2; const fs = parseInt(font.match(/(\d+)px/)[1]);
  const ct = canvasTex(tw, Math.ceil(fs * 1.6), (c, w, h) => { c.font = font; c.textAlign = 'center'; c.textBaseline = 'middle'; c.fillStyle = color; if (glowCol) { c.shadowColor = glowCol; c.shadowBlur = 18; } c.fillText(text, w / 2, h / 2 + fs * .04); });
  return texPlane(ct, width * tw / 400, { intensity });
}

// glowing tube along a curve with draw-on support
function glowTube(curve, radius, hex, k = 3, segs = 300) {
  const geo = new THREE.TubeGeometry(curve, segs, radius, 8, curve.closed);
  const m = new THREE.Mesh(geo, basicGlow(hex, k));
  m.userData.total = geo.index.count;
  m.userData.setProgress = p => geo.setDrawRange(0, Math.floor(clamp(p) * geo.index.count / 6) * 6);
  return m;
}

// ───────────────────────────────────────────── point system
class Pts {
  constructor(n, { opacity = 1 } = {}) {
    this.n = n;
    this.pos = new Float32Array(n * 3); this.size = new Float32Array(n).fill(.1); this.alpha = new Float32Array(n).fill(1); this.col = new Float32Array(n * 3).fill(1);
    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.BufferAttribute(this.pos, 3));
    g.setAttribute('aSize', new THREE.BufferAttribute(this.size, 1));
    g.setAttribute('aAlpha', new THREE.BufferAttribute(this.alpha, 1));
    g.setAttribute('aColor', new THREE.BufferAttribute(this.col, 3));
    this.geo = g;
    this.mat = new THREE.ShaderMaterial({
      uniforms: { uTex: { value: glowTex }, uScale: { value: PIX_SCALE }, uOpacity: { value: opacity } },
      vertexShader: /* glsl */`attribute float aSize; attribute float aAlpha; attribute vec3 aColor; uniform float uScale; varying float vA; varying vec3 vC;
        void main(){ vec4 mv = modelViewMatrix*vec4(position,1.); gl_PointSize = max(1.5, aSize*uScale/(-mv.z)); gl_Position = projectionMatrix*mv; vA=aAlpha; vC=aColor; }`,
      fragmentShader: /* glsl */`uniform sampler2D uTex; uniform float uOpacity; varying float vA; varying vec3 vC;
        void main(){ float a = texture2D(uTex, gl_PointCoord).a*vA*uOpacity; gl_FragColor = vec4(vC*a, a); }`,
      transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
    });
    this.obj = new THREE.Points(g, this.mat); this.obj.frustumCulled = false;
  }
  set(i, x, y, z, s, a, c) { this.pos[i * 3] = x; this.pos[i * 3 + 1] = y; this.pos[i * 3 + 2] = z; if (s !== undefined) this.size[i] = s; if (a !== undefined) this.alpha[i] = a; if (c) { this.col[i * 3] = c.r; this.col[i * 3 + 1] = c.g; this.col[i * 3 + 2] = c.b; } }
  commit() { for (const k of ['position', 'aSize', 'aAlpha', 'aColor']) this.geo.attributes[k].needsUpdate = true; }
}

// ───────────────────────────────────────────── environment: background, grid, dust
const bgMat = new THREE.ShaderMaterial({
  uniforms: { uRed: { value: 0 }, uTime: { value: 0 } },
  vertexShader: `varying vec3 vP; void main(){ vP = normalize(position); gl_Position = projectionMatrix*modelViewMatrix*vec4(position,1.); }`,
  fragmentShader: /* glsl */`varying vec3 vP; uniform float uRed; uniform float uTime;
    void main(){
      float y = vP.y;
      vec3 deep = vec3(0.002,0.004,0.012);
      vec3 hor  = mix(vec3(0.004,0.016,0.040), vec3(0.05,0.005,0.014), uRed);
      vec3 glowA = mix(vec3(0.01,0.06,0.11), vec3(0.13,0.01,0.025), uRed);
      vec3 glowB = mix(vec3(0.05,0.015,0.11), vec3(0.09,0.005,0.03), uRed);
      vec3 c = mix(hor, deep, smoothstep(-0.05, 0.75, abs(y)));
      float a = max(0., dot(vP, normalize(vec3(-0.6,0.25,-0.75))));
      float b = max(0., dot(vP, normalize(vec3(0.7,-0.1,-0.7))));
      c += glowA*pow(a,6.)*1.2 + glowB*pow(b,5.)*1.0;
      gl_FragColor = vec4(c,1.);
    }`,
  side: THREE.BackSide, depthWrite: false, fog: false,
});
const bg = new THREE.Mesh(new THREE.SphereGeometry(150, 48, 24), bgMat);
scene.add(bg);

const gridMat = new THREE.ShaderMaterial({
  uniforms: { uColor: { value: new THREE.Color(COL.cyan) }, uOpacity: { value: 0.5 }, uCam: { value: new THREE.Vector3() } },
  vertexShader: `varying vec3 vW; void main(){ vec4 w = modelMatrix*vec4(position,1.); vW = w.xyz; gl_Position = projectionMatrix*viewMatrix*w; }`,
  fragmentShader: /* glsl */`varying vec3 vW; uniform vec3 uColor; uniform float uOpacity; uniform vec3 uCam;
    void main(){ vec2 c = vW.xz*0.5; vec2 g = abs(fract(c-0.5)-0.5)/fwidth(c); float l = 1.-min(min(g.x,g.y),1.);
      vec2 c2 = vW.xz*0.1; vec2 g2 = abs(fract(c2-0.5)-0.5)/fwidth(c2); float l2 = 1.-min(min(g2.x,g2.y),1.);
      float d = length(vW.xz - uCam.xz); float fade = exp(-d*0.055) * smoothstep(60.,10.,d);
      float a = (l*0.45 + l2*0.9)*fade*uOpacity; gl_FragColor = vec4(uColor*a*1.4, a); }`,
  transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, fog: false,
});
const grid = new THREE.Mesh(new THREE.PlaneGeometry(240, 240), gridMat);
grid.rotation.x = -Math.PI / 2; grid.position.y = -3.2;
scene.add(grid);

const DUST = 1600;
const dust = new Pts(DUST, { opacity: 0.9 });
const dustBase = [];
for (let i = 0; i < DUST; i++) {
  dustBase.push([R(-36, 36), R(-3, 16), R(-45, 12), R(0, 100), R(.03, .11)]);
  const c = new THREE.Color().setHSL(R(.52, .72), .8, R(.55, .8));
  dust.set(i, 0, 0, 0, dustBase[i][4], R(.25, .7), c);
}
scene.add(dust.obj);
function updateDust(t, red) {
  const cr = new THREE.Color(COL.red);
  for (let i = 0; i < DUST; i++) {
    const [x, y, z, s] = dustBase[i];
    dust.pos[i * 3] = x + Math.sin(t * .11 + s) * .9;
    dust.pos[i * 3 + 1] = y + Math.sin(t * .17 + s * 1.7) * .6 + ((t * .08 + s) % 4) * .15;
    dust.pos[i * 3 + 2] = z + Math.cos(t * .09 + s * 2.1) * .9;
    dust.alpha[i] = (.25 + .35 * (0.5 + 0.5 * Math.sin(t * 1.3 + s * 7)));
  }
  dust.geo.attributes.position.needsUpdate = true; dust.geo.attributes.aAlpha.needsUpdate = true;
  dust.mat.uniforms.uOpacity.value = 0.9;
  dust.obj.material.uniforms.uOpacity.value = .9;
  if (red > 0) { /* tint handled by bg/grid */ }
}

// ───────────────────────────────────────────── UI overlay (captions, tags, HUD)
const ui = document.getElementById('ui');
const captions = [];
function caption(t0, t1, cls, html, { wordDelay = 0.055, start = 0.0 } = {}) {
  const el = document.createElement('div'); el.className = 'cap ' + cls; el.innerHTML = html; ui.appendChild(el);
  // split .t text nodes into words for kinetic type
  el.querySelectorAll('.t').forEach(tn => splitWords(tn));
  const words = [...el.querySelectorAll('.w')];
  const parts = [...el.querySelectorAll('.s,.b,.k,.n,.row')];
  captions.push({ t0, t1, el, words, parts, wordDelay, start });
  return el;
}
function splitWords(node) {
  const walk = n => {
    for (const ch of [...n.childNodes]) {
      if (ch.nodeType === 3) {
        const frag = document.createDocumentFragment();
        ch.textContent.split(/(\s+)/).forEach(p => { if (!p) return; if (/^\s+$/.test(p)) frag.appendChild(document.createTextNode(' ')); else { const s = document.createElement('span'); s.className = 'w'; s.textContent = p; frag.appendChild(s); } });
        ch.replaceWith(frag);
      } else if (ch.nodeType === 1 && ch.tagName !== 'BR') { if (ch.classList.contains('w')) continue; if (ch.children.length === 0 && !/\s/.test(ch.textContent.trim())) { ch.classList.add('w'); } else walk(ch); }
    }
  };
  walk(node);
}
function updateCaptions(t) {
  for (const c of captions) {
    if (t < c.t0 - .01 || t > c.t1 + .01) { c.el.style.opacity = 0; continue; }
    const out = easeIn(range(t, c.t1 - .55, c.t1));
    const base = c.el.classList.contains('statement') ? 'translateY(-50%) ' : c.el.classList.contains('habit') || c.el.classList.contains('check') ? 'translateY(-50%) ' : '';
    c.el.style.opacity = 1 - out;
    c.el.style.transform = base + `translateY(${-out * 26}px)`;
    c.el.style.filter = out > 0 ? `blur(${out * 6}px)` : 'none';
    const tt = t - c.t0 - c.start;
    c.words.forEach((w, i) => {
      const p = easeOut(range(tt, i * c.wordDelay, i * c.wordDelay + .65));
      w.style.opacity = p; w.style.transform = `translateY(${(1 - p) * 46}px) rotateX(${(1 - p) * 70}deg)`;
      w.style.filter = p < 1 ? `blur(${(1 - p) * 10}px)` : 'none';
    });
    c.parts.forEach(p => {
      const d = parseFloat(p.dataset.d || (p.classList.contains('k') ? 0 : p.classList.contains('n') ? .1 : .45));
      const q = easeOut(range(tt, d, d + .8));
      p.style.opacity = q; p.style.transform = `translateY(${(1 - q) * 24}px)`;
      const bar = p.querySelector('.bar'); if (bar) bar.style.transform = `scaleX(${q})`;
      const box = p.querySelector('.box svg path'); if (box) { box.style.strokeDashoffset = 60 * (1 - easeOut(range(tt, d + .25, d + .7))); }
    });
  }
}

const tags = [];
function tag(t0, t1, cls, html, anchor, { len = 80, dx = 0, side = 'up' } = {}) {
  const el = document.createElement('div'); el.className = 'tag ' + cls;
  el.innerHTML = `<div class="ln"></div><div class="dot"></div><div class="pill">${html}</div>`;
  ui.appendChild(el);
  tags.push({ t0, t1, el, anchor, len, dx, side, ln: el.querySelector('.ln'), pill: el.querySelector('.pill'), dot: el.querySelector('.dot') });
}
const _v = new THREE.Vector3();
function project(v) { _v.copy(v).project(camera); return [(_v.x + 1) / 2 * W, (1 - _v.y) / 2 * H, _v.z]; }
function updateTags(t) {
  for (const g of tags) {
    if (t < g.t0 || t > g.t1) { g.el.style.opacity = 0; continue; }
    const p = typeof g.anchor === 'function' ? g.anchor() : g.anchor.getWorldPosition(new THREE.Vector3());
    const [x, y, z] = project(p);
    const a = easeOut(range(t, g.t0, g.t0 + .5)), o = easeIn(range(t, g.t1 - .4, g.t1));
    g.el.style.opacity = (z < 1 ? 1 : 0) * (1 - o);
    g.el.style.transform = `translate(${x}px,${y}px)`;
    const L = g.len * a;
    if (g.side === 'up') { g.ln.style.top = (-L) + 'px'; g.ln.style.height = L + 'px'; g.pill.style.top = 'auto'; g.pill.style.bottom = (L + 4) + 'px'; }
    else { g.ln.style.top = '0px'; g.ln.style.height = L + 'px'; g.ln.style.transform = 'scaleY(-1)'; g.pill.style.bottom = 'auto'; g.pill.style.top = (L + 4) + 'px'; }
    g.pill.style.left = g.dx + 'px';
    const pq = easeBack(range(t, g.t0 + .2, g.t0 + .7));
    g.pill.style.transform = `translateX(-50%) scale(${Math.max(0, pq)})`;
    g.dot.style.transform = `scale(${easeBack(range(t, g.t0, g.t0 + .35)) * (1 + .25 * Math.sin(t * 6))})`;
  }
}

const hud = document.getElementById('hud');
const CHAPTERS = [
  [0, '00', 'Intro'], [11, '01', 'Your digital life'], [27, '02', 'The threats'], [47, '03', 'Habit 1 · Passwords'], [64, '04', 'Habit 2 · Two-factor'],
  [79, '05', 'Habit 3 · Phishing'], [95, '06', 'Habit 4 · Updates'], [108, '07', 'Habit 5 · Backups'], [122, '08', 'Habit 6 · Encryption'], [136, '09', 'Recap'],
];
const progEl = document.getElementById('prog');
CHAPTERS.slice(1).forEach(([s]) => { const m = document.createElement('s'); m.style.left = (s / DURATION * 100) + '%'; progEl.appendChild(m); });
function updateHud(t) {
  hud.style.opacity = env(t, 10.2, DURATION - 3.2, 1, 1.2) * 0.95;
  let ch = CHAPTERS[0]; for (const c of CHAPTERS) if (t >= c[0]) ch = c;
  document.getElementById('chn').textContent = ch[1] + ' / 09';
  document.getElementById('cht').textContent = ch[2];
  document.getElementById('progbar').style.width = (t / DURATION * 100) + '%';
}

// ───────────────────────────────────────────── scene registry
const scenes = [];
function defineScene(name, start, end, build) {
  const group = new THREE.Group(); group.visible = false; scene.add(group);
  const s = { name, start, end, group };
  s.update = build(group, start, end);
  scenes.push(s);
}
let viewShift = 0, redAmt = 0, gridOn = 1;
function cam(px, py, pz, lx, ly, lz, roll = 0) { camera.position.set(px, py, pz); camera.up.set(Math.sin(roll), Math.cos(roll), 0); camera.lookAt(lx, ly, lz); }

// ───────────────────────────────────────────── reusable: dotted globe
function createGlobe(N = 2400, r = 2.2) {
  const g = new THREE.Group();
  const pts = new Pts(N);
  const tgt = [], src = [], del = [], land = [];
  const gold = Math.PI * (3 - Math.sqrt(5));
  const lr = new THREE.Color(COL.cyan).multiplyScalar(2.2), sea = new THREE.Color(0x3b82f6).multiplyScalar(.9);
  for (let i = 0; i < N; i++) {
    const y = 1 - (i / (N - 1)) * 2, rad = Math.sqrt(1 - y * y), th = gold * i;
    const x = Math.cos(th) * rad, z = Math.sin(th) * rad;
    const n = Math.sin(x * 3.1 + 1.3) * Math.sin(y * 3.7 + .4) * Math.cos(z * 2.9 - .7) + .45 * Math.sin(x * 7 + z * 5) * Math.cos(y * 6);
    const isLand = n > 0.08;
    land.push(isLand);
    tgt.push(new THREE.Vector3(x, y, z).multiplyScalar(r));
    const d = new THREE.Vector3(R(-1, 1), R(-1, 1), R(-1, 1)).normalize().multiplyScalar(R(9, 22));
    src.push(d);
    del.push(R(0, .45));
    pts.set(i, 0, 0, 0, isLand ? .075 : .04, isLand ? 1 : .55, isLand ? lr : sea);
  }
  pts.commit();
  g.add(pts.obj);
  const core = new THREE.Mesh(new THREE.SphereGeometry(r * .97, 64, 32), fresnelMat(COL.blue, { power: 2.5, intensity: 1.2, base: .02 }));
  g.add(core);
  const wire = new THREE.Mesh(new THREE.IcosahedronGeometry(r * .78, 2), new THREE.MeshBasicMaterial({ color: glow(COL.violet, 1.2), wireframe: true, transparent: true, opacity: .25, depthWrite: false, blending: THREE.AdditiveBlending }));
  g.add(wire);
  const rings = [];
  for (let k = 0; k < 3; k++) {
    const ring = new THREE.Group();
    const tor = new THREE.Mesh(new THREE.TorusGeometry(r * 1.45 + k * .32, .012, 8, 220), basicGlow(k === 1 ? COL.violet : COL.cyan, 2.2));
    ring.add(tor);
    const sat = new THREE.Mesh(new THREE.SphereGeometry(.07, 16, 8), basicGlow(COL.white, 5)); sat.position.x = r * 1.45 + k * .32; ring.add(sat);
    ring.rotation.set(Math.PI / 2 + (k - 1) * .5, k * .7, (k - 1) * .3);
    g.add(ring); rings.push(ring);
  }
  const tmp = new THREE.Vector3();
  return {
    group: g,
    update(prog, t, ringProg = 1) {
      for (let i = 0; i < N; i++) {
        const p = easeIO(clamp((prog - del[i]) / .55));
        tmp.copy(src[i]).lerp(tgt[i], p);
        const sw = (1 - p) * .3;
        pts.pos[i * 3] = tmp.x + Math.sin(t * 2 + i) * sw; pts.pos[i * 3 + 1] = tmp.y + Math.cos(t * 1.7 + i) * sw; pts.pos[i * 3 + 2] = tmp.z;
        pts.alpha[i] = (land[i] ? 1 : .55) * (.35 + .65 * p) * (.75 + .25 * Math.sin(t * 3 + i * .37));
      }
      pts.commit();
      const cp = easeOut(range(prog, .55, 1));
      core.material.uniforms.uOpacity.value = cp; wire.material.opacity = .22 * cp;
      wire.rotation.y = -t * .15; pts.obj.rotation.y = t * .12; core.rotation.y = t * .12;
      rings.forEach((ri, k) => { const s = easeBack(range(ringProg, k * .15, .55 + k * .15)); ri.scale.setScalar(Math.max(.001, s)); ri.children[0].rotation.z = 0; ri.rotation.z += 0; ri.children[1].position.set(Math.cos(t * (.6 + k * .25) + k) * (r * 1.45 + k * .32), Math.sin(t * (.6 + k * .25) + k) * (r * 1.45 + k * .32), 0); });
    },
  };
}

function shieldCurve(s = 1) {
  const p = [[0, 3.15], [1.35, 2.88], [2.6, 2.5], [2.66, 1.0], [2.42, -0.6], [1.62, -2.08], [0, -3.4], [-1.62, -2.08], [-2.42, -0.6], [-2.66, 1.0], [-2.6, 2.5], [-1.35, 2.88]];
  return new THREE.CatmullRomCurve3(p.map(([x, y]) => new THREE.Vector3(x * s, y * s, 0)), true, 'centripetal');
}

// ═════════════════════════════════════════════ SCENE 0 · INTRO (0–11)
defineScene('intro', 0, 11, (G) => {
  const globe = createGlobe(); G.add(globe.group);
  const sh = new THREE.Group(); G.add(sh);
  const s1 = glowTube(shieldCurve(1), .045, COL.cyan, 4, 500); sh.add(s1);
  const s2 = glowTube(shieldCurve(.9), .018, COL.violet, 3, 500); sh.add(s2);
  const shape = new THREE.Shape(shieldCurve(1).getPoints(120).map(v => new THREE.Vector2(v.x, v.y)));
  const fill = new THREE.Mesh(new THREE.ShapeGeometry(shape), new THREE.MeshBasicMaterial({ color: glow(COL.cyan, .5), transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide }));
  fill.position.z = -1.2; sh.add(fill);
  // orbiting light sparks along shield
  const sparks = new Pts(40); sh.add(sparks.obj);
  const curve = shieldCurve(1);
  // scanning rings expanding from globe
  const waves = [];
  for (let i = 0; i < 3; i++) { const w = new THREE.Mesh(new THREE.RingGeometry(.98, 1, 128), new THREE.MeshBasicMaterial({ color: glow(COL.cyan, 2), transparent: true, opacity: 0, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false })); w.rotation.x = -Math.PI / 2; w.position.y = -3.19; G.add(w); waves.push(w); }

  caption(5.6, 10.6, 'hero', `<div class="t">DATA PROTECTION</div><div class="s">Cyber security — <b>explained for everyone</b></div>`, { wordDelay: .12 });
  caption(.6, 3.4, 'statement', `<div class="t" style="font-size:56px;font-weight:300;letter-spacing:.3em;color:#a9c6dd">A 2-MINUTE GUIDE</div>`, { wordDelay: .1 });

  return (lt) => {
    const gp = range(lt, .2, 4.2);
    globe.update(gp, lt, range(lt, 3.2, 5.5));
    const lift = easeIO(range(lt, 4.5, 7.5));
    G.position.y = 0;
    globe.group.position.y = lerp(0, 1.25, lift);
    sh.position.y = globe.group.position.y;
    const sp = easeIO(range(lt, 3.6, 6.4));
    s1.userData.setProgress(sp); s2.userData.setProgress(easeIO(range(lt, 4.0, 6.8)));
    s1.visible = sp > 0; s2.visible = lt > 4;
    fill.material.opacity = .07 * easeOut(range(lt, 6, 8)) * (0.8 + .2 * Math.sin(lt * 3));
    sh.rotation.y = Math.sin(lt * .4) * .12;
    for (let i = 0; i < 40; i++) {
      const u = (i / 40 + lt * .06) % 1; const p = curve.getPointAt(u);
      const a = easeOut(range(lt, 6.2, 7.5)) * (0.4 + .6 * hash(i));
      sparks.set(i, p.x, p.y, p.z + .05, .09 + .08 * hash(i, 2), a, glow(i % 3 ? COL.cyan : COL.white, 1.8));
    }
    sparks.commit();
    waves.forEach((w, i) => { const q = ((lt - 1.5 - i * 1.3) / 4); const qq = q - Math.floor(q); const on = lt > 1.5 + i * 1.3 ? 1 : 0; w.scale.setScalar(1 + qq * 14); w.material.opacity = on * (1 - qq) * .22; });
    // camera
    const a = lt * .05 - .1;
    const d = lerp(10.5, 16.5, easeIO(range(lt, 3.5, 8.5)));
    cam(Math.sin(a) * d, lerp(.4, 1.2, easeIO(range(lt, 0, 10))), Math.cos(a) * d, 0, lerp(0, .55, easeIO(range(lt, 4, 8))), 0);
    viewShift = 0; redAmt = 0; gridOn = 1;
  };
});

// ═════════════════════════════════════════════ SCENE 1 · YOUR DIGITAL LIFE (11–27)
defineScene('life', 11, 27, (G, T0) => {
  // phone
  const phone = new THREE.Group(); G.add(phone);
  const body = new THREE.Mesh(new RoundedBoxGeometry(1.7, 3.4, .16, 6, .2), metalMat); phone.add(body);
  const scr = canvasTex(512, 1024, (c, w, h) => {
    const g = c.createLinearGradient(0, 0, w, h); g.addColorStop(0, '#0b1a3a'); g.addColorStop(1, '#12072e'); c.fillStyle = g; c.beginPath(); c.roundRect(0, 0, w, h, 54); c.fill();
    c.fillStyle = '#e8f3ff'; c.font = '300 120px Inter'; c.textAlign = 'center'; c.fillText('9:41', w / 2, 230);
    c.font = '500 30px Inter'; c.fillStyle = '#8fb3cc'; c.fillText('Friday, December 11', w / 2, 285);
    const apps = ['photo', 'chat', 'card', 'heart', 'pin', 'mail', 'user', 'cloud', 'lock', 'bank', 'folder', 'key'];
    const cols = [CSS.cyan, CSS.violet, CSS.amber, CSS.red, CSS.green, CSS.blue];
    apps.forEach((a, i) => { const x = 70 + (i % 3) * 186, y = 380 + Math.floor(i / 3) * 160; const col = cols[i % cols.length];
      c.fillStyle = hexA(col, .16); c.strokeStyle = hexA(col, .7); c.lineWidth = 3; c.beginPath(); c.roundRect(x, y, 120, 120, 30); c.fill(); c.stroke(); icon(c, a, x + 60, y + 60, 34, col, 7, 10); });
    c.fillStyle = 'rgba(232,243,255,.5)'; c.beginPath(); c.roundRect(w / 2 - 70, h - 40, 140, 8, 4); c.fill();
  });
  const screen = texPlane(scr, 1.56, { intensity: 1.25 }); screen.position.z = .085; phone.add(screen);
  const phoneGlow = new THREE.Mesh(new RoundedBoxGeometry(1.76, 3.46, .1, 6, .22), fresnelMat(COL.cyan, { power: 1.5, intensity: .9 })); phone.add(phoneGlow);

  const items = [['photo', CSS.cyan, 'Photos'], ['chat', CSS.violet, 'Messages'], ['card', CSS.amber, 'Payments'], ['heart', CSS.red, 'Health'], ['pin', CSS.green, 'Location'], ['mail', CSS.blue, 'Email']];
  const tiles = items.map(([n, c]) => { const t = makeTile(n, c, 1.15); G.add(t); return t; });
  const labels = items.map(([, c, l]) => { const m = makeText(l, { font: '600 46px Inter', color: '#e8f3ff', width: 1.25, intensity: 1.15 }); G.add(m); return m; });

  // cloud + servers
  const cloud = new THREE.Group(); cloud.position.set(0, 3.6, -10); G.add(cloud);
  const blobs = [[0, 0, 0, 1.6], [-1.6, -.4, .2, 1.15], [1.7, -.35, .1, 1.2], [-.8, .7, -.2, 1.15], [.9, .65, -.1, 1.1], [-2.8, -.7, 0, .75], [2.9, -.7, 0, .75]];
  const cm = fresnelMat(COL.cyan, { power: 1.8, intensity: 1.3, base: .03 });
  blobs.forEach(([x, y, z, r]) => { const m = new THREE.Mesh(new THREE.SphereGeometry(r, 40, 24), cm); m.position.set(x, y, z); cloud.add(m); });
  const racks = new THREE.Group(); racks.position.set(0, -3.2, -10); G.add(racks);
  const ledGeo = new THREE.BoxGeometry(.5, .05, .02); const ledMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
  const leds = new THREE.InstancedMesh(ledGeo, ledMat, 5 * 14); let li = 0;
  const mtx = new THREE.Matrix4();
  for (let k = 0; k < 5; k++) {
    const rx = (k - 2) * 1.7;
    const rack = new THREE.Mesh(new RoundedBoxGeometry(1.3, 3.6, 1.2, 3, .06), darkMetal); rack.position.set(rx, 1.8, 0); racks.add(rack);
    for (let j = 0; j < 14; j++) { mtx.makeTranslation(rx - .15, .5 + j * .22, .61); leds.setMatrixAt(li++, mtx); }
  }
  racks.add(leds);
  const pulses = new Pts(6 * 10 * 4); G.add(pulses.obj);
  const tmpA = new THREE.Vector3(), tmpB = new THREE.Vector3(), tmpC = new THREE.Vector3(), q = new THREE.Vector3();
  const tilePos = items.map(() => new THREE.Vector3());

  caption(.6, 6.8, 'lower', `<div class="t">Every day, you create <em>data.</em></div><div class="s">Photos, messages, payments, health records, locations…</div>`);
  caption(7.4, 15.6, 'lower', `<div class="t">It lives on your devices — <em>and in the cloud.</em></div><div class="s">That makes it valuable. And worth protecting.</div>`);
  // absolute times for captions are relative to scene start in this helper -> convert below
  captions.slice(-2).forEach(c => { c.t0 += T0; c.t1 += T0; });

  return (lt, t) => {
    phone.position.set(0, .35 + Math.sin(lt * 1.2) * .08, 0);
    phone.rotation.set(Math.sin(lt * .5) * .05, Math.sin(lt * .35) * .25 + lerp(-.6, 0, easeOut(range(lt, 0, 2))), 0);
    phone.scale.setScalar(easeBack(range(lt, 0, 1.1)));
    const ringA = lt * .28;
    items.forEach((_, i) => {
      const a = ringA + i / items.length * Math.PI * 2;
      const rr = 3.4;
      tmpA.set(Math.cos(a) * rr, .35 + Math.sin(a) * .9 * .35 + Math.sin(a) * .2, Math.sin(a) * rr * .55);
      const p = easeOut(range(lt, 1.1 + i * .32, 2.0 + i * .32));
      tiles[i].position.copy(phone.position).lerp(tmpA, p);
      tiles[i].scale.setScalar(Math.max(.001, easeBack(range(lt, 1.1 + i * .32, 1.8 + i * .32))));
      tiles[i].lookAt(camera.position);
      labels[i].position.copy(tiles[i].position).add(q.set(0, -.88, 0));
      labels[i].lookAt(camera.position); labels[i].scale.setScalar(Math.max(.001, easeOut(range(lt, 1.6 + i * .32, 2.2 + i * .32))));
      tilePos[i].copy(tiles[i].position);
    });
    // cloud & racks appear
    const cp = easeOut(range(lt, 7, 9.5));
    cloud.scale.setScalar(Math.max(.001, cp)); cloud.position.y = 3.6 + Math.sin(lt) * .1; cm.uniforms.uOpacity.value = cp;
    racks.position.y = lerp(-9, -3.2, easeOut(range(lt, 7.6, 9.8)));
    for (let k = 0; k < leds.count; k++) { const on = hash(k, Math.floor(lt * 6 + k * .3)) > .35; leds.setColorAt(k, glow(on ? (k % 5 === 0 ? COL.green : COL.cyan) : 0x0a2030, on ? 3 : 1)); }
    leds.instanceColor.needsUpdate = true;
    // data pulses from tiles to cloud
    let pi = 0; const sp = range(lt, 8.5, 10);
    tmpC.set(0, cloud.position.y - .6, cloud.position.z);
    for (let i = 0; i < 6; i++) for (let k = 0; k < 10; k++) for (let tr = 0; tr < 4; tr++) {
      const u = ((lt * .42 + k / 10 + i * .13) % 1) - tr * .012;
      const uu = clamp(u);
      tmpB.copy(tilePos[i]).add(tmpC).multiplyScalar(.5); tmpB.y += 3.2;
      // quadratic bezier
      const x = (1 - uu) * (1 - uu) * tilePos[i].x + 2 * (1 - uu) * uu * tmpB.x + uu * uu * tmpC.x;
      const y = (1 - uu) * (1 - uu) * tilePos[i].y + 2 * (1 - uu) * uu * tmpB.y + uu * uu * tmpC.y;
      const z = (1 - uu) * (1 - uu) * tilePos[i].z + 2 * (1 - uu) * uu * tmpB.z + uu * uu * tmpC.z;
      const col = new THREE.Color(items[i][1]).multiplyScalar(2.6);
      pulses.set(pi++, x, y, z, (.16 - tr * .03), sp * Math.sin(uu * Math.PI) * (1 - tr * .22), col);
    }
    pulses.commit();
    // camera
    const pull = easeIO(range(lt, 6.5, 11));
    const a = lerp(-.15, .35, easeIO(range(lt, 0, 16)));
    const d = lerp(10.5, 17.5, pull);
    cam(Math.sin(a) * d, lerp(.8, 3.2, pull), Math.cos(a) * d, 0, lerp(.3, .2, pull), lerp(0, -4, pull));
    viewShift = 0; redAmt = 0; gridOn = 1;
  };
});

// ═════════════════════════════════════════════ SCENE 2 · THREATS (27–47)
defineScene('threats', 27, 47, (G, T0) => {
  const core = new THREE.Group(); G.add(core);
  const N = 5, n3 = N * N * N, sp = .42;
  const cubes = new THREE.InstancedMesh(new RoundedBoxGeometry(.32, .32, .32, 2, .05), new THREE.MeshBasicMaterial({ color: 0xffffff }), n3);
  core.add(cubes);
  const home = []; for (let x = 0; x < N; x++) for (let y = 0; y < N; y++) for (let z = 0; z < N; z++) home.push(new THREE.Vector3((x - 2) * sp, (y - 2) * sp, (z - 2) * sp));
  const coreGlow = new THREE.Mesh(new THREE.SphereGeometry(1.75, 48, 24), fresnelMat(COL.cyan, { power: 2.5, intensity: 1.0 })); core.add(coreGlow);
  const stolen = home.map((_, i) => hash(i, 3) > .78 && home[i].length() > 0.8);
  const stolenDir = home.map((h, i) => new THREE.Vector3(1.6, -0.3 + hash(i, 5) * .6, .3 + hash(i, 6) * .4).normalize().add(h.clone().normalize().multiplyScalar(.35)));

  // phishing hook with bait envelope
  const hook = new THREE.Group(); G.add(hook);
  const hc = new THREE.CatmullRomCurve3([[0, 0], [0, -1.1], [.02, -1.55], [.3, -1.92], [.68, -1.82], [.82, -1.45], [.72, -1.15]].map(([x, y]) => new THREE.Vector3(x, y, 0)));
  const hookMesh = new THREE.Mesh(new THREE.TubeGeometry(hc, 80, .06, 10), new THREE.MeshPhysicalMaterial({ color: 0xcfd8e3, metalness: 1, roughness: .15, clearcoat: 1 }));
  hook.add(hookMesh);
  const barb = new THREE.Mesh(new THREE.ConeGeometry(.09, .32, 12), hookMesh.material); barb.position.set(.7, -1.05, 0); barb.rotation.z = .5; hook.add(barb);
  const lineM = new THREE.Mesh(new THREE.CylinderGeometry(.008, .008, 12, 6), basicGlow(COL.white, 1.6)); lineM.position.y = 6; hook.add(lineM);
  const bait = makeTile('mail', CSS.red, .95); bait.position.set(.45, -2.4, 0); hook.add(bait);
  // viruses
  const viruses = [];
  const vMat = new THREE.MeshStandardMaterial({ color: 0x2a0710, emissive: glow(COL.red, 1), emissiveIntensity: 1.2, metalness: .4, roughness: .35 });
  const spikeMat = basicGlow(COL.red, 3);
  const icoDirs = []; { const g = new THREE.IcosahedronGeometry(1, 1); const p = g.attributes.position; const seen = new Set(); for (let i = 0; i < p.count; i++) { const k = `${p.getX(i).toFixed(3)},${p.getY(i).toFixed(3)},${p.getZ(i).toFixed(3)}`; if (!seen.has(k)) { seen.add(k); icoDirs.push(new THREE.Vector3(p.getX(i), p.getY(i), p.getZ(i)).normalize()); } } }
  for (let k = 0; k < 3; k++) {
    const v = new THREE.Group();
    v.add(new THREE.Mesh(new THREE.IcosahedronGeometry(.42, 2), vMat));
    icoDirs.forEach(d => { const s = new THREE.Mesh(new THREE.CylinderGeometry(.02, .035, .28, 6), vMat); s.position.copy(d).multiplyScalar(.52); s.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), d); v.add(s); const b = new THREE.Mesh(new THREE.SphereGeometry(.055, 10, 6), spikeMat); b.position.copy(d).multiplyScalar(.68); v.add(b); });
    v.add(new THREE.Mesh(new THREE.SphereGeometry(.8, 24, 12), fresnelMat(COL.red, { power: 2, intensity: 1.2 })));
    G.add(v); viruses.push(v);
  }
  // weak password
  const weak = canvasTex(640, 220); const weakM = texPlane(weak, 2.6, { intensity: 1.6 }); G.add(weakM);
  // breach beam
  const beamOrigin = new THREE.Vector3(5.8, -1.8, -1.2);
  const beam = new THREE.Mesh(new THREE.CylinderGeometry(.03, .03, 1, 8, 1, true), basicGlow(COL.red, 4)); G.add(beam);
  const beamGlow = new THREE.Mesh(new THREE.CylinderGeometry(.16, .16, 1, 16, 1, true), fresnelMat(COL.red, { power: 1, intensity: .8 })); G.add(beamGlow);
  const hacker = makeTile('bug', CSS.red, 1.0); hacker.position.copy(beamOrigin); G.add(hacker);
  // red sparks
  const sparks = new Pts(160); G.add(sparks.obj);

  const T = x => T0 + x;
  caption(T(.6), T(6.2), 'lower', `<div class="t">Your data is <em>valuable</em> —</div><div class="s" data-d=".6" style="font-size:52px;font-weight:800;color:#ff5a78">to criminals, too.</div>`);
  caption(T(15.0), T(19.8), 'lower', `<div class="t">The good news?</div><div class="s" data-d=".55" style="font-size:46px;font-weight:700;color:#e8f3ff">A few simple <span style="color:#34d399">habits</span> stop most attacks.</div>`);
  tag(T(3.4), T(14.3), 'red', 'Phishing<small>fake messages that steal logins</small>', bait, { len: 70 });
  tag(T(7.3), T(14.3), 'red', 'Malware<small>harmful software</small>', viruses[0], { len: 80 });
  tag(T(9.6), T(14.3), 'red', 'Weak passwords<small>guessed in seconds</small>', weakM, { len: 50, side: 'down' });
  tag(T(11.9), T(14.6), 'red', 'Data breaches<small>stolen in bulk</small>', hacker, { len: 70, side: 'down' });

  const m4 = new THREE.Matrix4(), qq = new THREE.Quaternion(), sc = new THREE.Vector3(), pp = new THREE.Vector3(), up = new THREE.Vector3(0, 1, 0);
  return (lt) => {
    redAmt = easeIO(range(lt, 1.2, 3.5)) * (1 - easeIO(range(lt, 14.6, 16.8)));
    viewShift = 0; gridOn = 1;
    // core
    core.rotation.set(lt * .12, lt * .2, 0);
    core.scale.setScalar(easeBack(range(lt, 0, 1.2)));
    const breach = easeIO(range(lt, 12.2, 13.8)) * (1 - easeIO(range(lt, 15.2, 17.2)));
    const cyan = glow(COL.cyan, .75), red = glow(COL.red, 1.1);
    for (let i = 0; i < n3; i++) {
      pp.copy(home[i]); let s = 1;
      const wob = Math.sin(lt * 2 + i * .7) * .02; pp.multiplyScalar(1 + wob);
      if (stolen[i] && breach > 0) { const d = stolenDir[i].clone().applyQuaternion(core.quaternion.clone().invert()); pp.addScaledVector(d, breach * (6 + hash(i) * 3)); s = 1 - breach * .6; }
      m4.compose(pp, qq.identity(), sc.setScalar(s)); cubes.setMatrixAt(i, m4);
      const pulseC = .7 + .5 * Math.sin(lt * 3 - home[i].length() * 3);
      cubes.setColorAt(i, (stolen[i] && breach > 0 ? red.clone() : cyan.clone().lerp(red, redAmt * .55)).multiplyScalar(pulseC));
    }
    cubes.instanceMatrix.needsUpdate = true; cubes.instanceColor.needsUpdate = true;
    coreGlow.material.uniforms.uColor.value.set(COL.cyan).lerp(new THREE.Color(COL.red), redAmt);

    const out = 1 - easeIn(range(lt, 14.2, 15.4));
    // hook
    const hk = easeOut(range(lt, 2, 3.6));
    hook.position.set(-3.7, lerp(9, 2.3, hk) + Math.sin(lt * 1.3) * .12, .8);
    hook.rotation.z = Math.sin(lt * 1.1) * .08; hook.scale.setScalar(Math.max(.001, out));
    bait.rotation.y = Math.sin(lt * 1.6) * .4;
    // viruses
    viruses.forEach((v, k) => {
      const a = lt * .55 + k * 2.1; const rr = 3.4 + .3 * Math.sin(lt + k);
      v.position.set(Math.cos(a) * rr, Math.sin(lt * .8 + k) * .9 + (k - 1) * .5, Math.sin(a) * rr);
      v.rotation.set(lt * .7 + k, lt * .5, 0);
      v.scale.setScalar(Math.max(.001, easeBack(range(lt, 6.6 + k * .25, 7.4 + k * .25)) * out * (1 + .06 * Math.sin(lt * 5 + k))));
    });
    // weak password
    const wp = range(lt, 9.2, 10);
    weakM.position.set(3.4, 2.5, 1.2); weakM.lookAt(camera.position);
    weakM.scale.setScalar(Math.max(.001, easeBack(wp) * out));
    const crack = range(lt, 10.4, 11.2);
    weak.draw((c, w, h) => {
      c.fillStyle = 'rgba(40,6,14,.75)'; c.strokeStyle = CSS.red; c.lineWidth = 5; c.shadowColor = CSS.red; c.shadowBlur = 20;
      c.beginPath(); c.roundRect(10, 10, w - 20, h - 20, 26); c.fill(); c.stroke(); c.shadowBlur = 0;
      c.font = '700 26px Mono'; c.fillStyle = '#ff8aa0'; c.textAlign = 'left'; c.fillText('PASSWORD', 46, 62);
      const jit = crack > 0 && crack < 1 ? (hash(Math.floor(lt * 30)) - .5) * 10 : 0;
      c.font = '700 92px Mono'; c.fillStyle = '#fff'; c.shadowColor = CSS.red; c.shadowBlur = 16; c.fillText('123456', 46 + jit, 165);
      if (crack > 0) { c.strokeStyle = '#fff'; c.lineWidth = 4; c.shadowBlur = 20; c.beginPath(); const L = crack; c.moveTo(380, 30); c.lineTo(lerp(380, 340, L), lerp(30, 90, L)); c.lineTo(lerp(380, 410, L), lerp(30, 130, L)); c.lineTo(lerp(380, 360, L), lerp(30, 200, L)); c.stroke();
        c.font = '800 34px Inter'; c.fillStyle = CSS.red; c.textAlign = 'right'; c.globalAlpha = crack; c.fillText('CRACKED', w - 46, 64); c.globalAlpha = 1; }
    });
    // breach beam
    const bp = easeOut(range(lt, 11.6, 12.3)) * out;
    hacker.scale.setScalar(Math.max(.001, easeBack(range(lt, 11.5, 12.1)) * out)); hacker.lookAt(camera.position);
    const len = beamOrigin.length() - 1.2;
    const dir = beamOrigin.clone().normalize().negate();
    [beam, beamGlow].forEach(b => { b.visible = bp > 0.01; b.scale.set(1, Math.max(.001, len * bp), 1); b.position.copy(beamOrigin).addScaledVector(dir, len * bp / 2); b.quaternion.setFromUnitVectors(up, dir); });
    beamGlow.material.uniforms.uOpacity.value = .7 + .3 * Math.sin(lt * 20);
    // sparks around hit point
    for (let i = 0; i < 160; i++) {
      const life = ((lt * 1.6 + hash(i)) % 1);
      const hit = dir.clone().multiplyScalar(-1.25);
      const vdir = new THREE.Vector3(hash(i, 1) - .5, hash(i, 2) - .2, hash(i, 3) - .5).normalize();
      pp.copy(hit).addScaledVector(vdir, life * 1.6);
      sparks.set(i, pp.x, pp.y, pp.z, .07 * (1 - life), bp * (1 - life) * (lt < 14.6 ? 1 : 0), glow(i % 4 ? COL.red : COL.amber, 2.5));
    }
    sparks.commit();
    // camera
    const a = lerp(-.25, .3, easeIO(range(lt, 0, 20)));
    const d = lerp(12.5, 11, easeIO(range(lt, 0, 6))) + easeIO(range(lt, 14.5, 20)) * 1.5;
    cam(Math.sin(a) * d, lerp(1.5, 2.2, Math.sin(lt * .2) * .5 + .5), Math.cos(a) * d, .2, .4, 0);
  };
});

// ───────────────────────────────────────────── habit card helper
function habit(t0, t1, n, title, body) {
  caption(t0, t1, 'habit', `<div class="k"><span>HABIT ${String(n).padStart(2, '0')} / 06</span><span class="bar"></span></div><div class="n">0${n}</div><div class="t">${title}</div><div class="b" data-d=".9">${body}</div>`, { wordDelay: .07 });
}

// ═════════════════════════════════════════════ SCENE 3 · PASSWORDS (47–64)
defineScene('passwords', 47, 64, (G, T0) => {
  const T = x => T0 + x;
  // padlock
  const lock = new THREE.Group(); lock.position.set(-1.0, -.3, 0); G.add(lock);
  const lbody = new THREE.Mesh(new RoundedBoxGeometry(2.1, 1.8, .85, 5, .2), metalMat); lock.add(lbody);
  const khCt = canvasTex(256, 256, (c, w) => { c.fillStyle = '#fff'; c.shadowColor = '#fff'; c.shadowBlur = 20; c.beginPath(); c.arc(w / 2, 100, 34, 0, Math.PI * 2); c.fill(); c.beginPath(); c.moveTo(w / 2 - 20, 110); c.lineTo(w / 2 + 20, 110); c.lineTo(w / 2 + 12, 190); c.lineTo(w / 2 - 12, 190); c.fill(); });
  const kh = texPlane(khCt, .9, { intensity: 2.4 }); kh.position.z = .43; lock.add(kh);
  const shPivot = new THREE.Group(); shPivot.position.set(-.62, .9, 0); lock.add(shPivot);
  const shMat = new THREE.MeshPhysicalMaterial({ color: 0xdfe7f1, metalness: 1, roughness: .12, clearcoat: 1 });
  const arc = new THREE.Mesh(new THREE.TorusGeometry(.62, .14, 20, 64, Math.PI), shMat); arc.position.set(.62, .55, 0); shPivot.add(arc);
  const legL = new THREE.Mesh(new THREE.CylinderGeometry(.14, .14, .75, 20), shMat); legL.position.set(0, .2, 0); shPivot.add(legL);
  const legR = legL.clone(); legR.position.set(1.24, .2, 0); shPivot.add(legR);
  const ring = new THREE.Mesh(new THREE.RingGeometry(1.55, 1.62, 128), new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false }));
  ring.rotation.x = -Math.PI / 2; ring.position.y = -1.2; lock.add(ring);
  const ring2 = ring.clone(); ring2.material = ring.material.clone(); lock.add(ring2);
  const lockAura = new THREE.Mesh(new THREE.SphereGeometry(1.9, 40, 20), fresnelMat(COL.cyan, { power: 2.4, intensity: 1 })); lock.add(lockAura);

  // password panel
  const panel = canvasTex(1024, 660);
  const panelM = texPlane(panel, 4.6, { intensity: 1.25 }); panelM.position.set(3.4, .25, .2); panelM.rotation.y = -.22; G.add(panelM);
  const panelBack = new THREE.Mesh(new RoundedBoxGeometry(4.75, 3.08, .08, 4, .14), glassMat); panelBack.position.copy(panelM.position); panelBack.position.z -= .06; panelBack.rotation.y = -.22; G.add(panelBack);

  const weak = '123456', strong = 'Purple-Tiger-Rides-42-Waves!';
  const accounts = [['mail', 'Email', CSS.blue], ['bank', 'Bank', CSS.amber], ['card', 'Shopping', CSS.violet], ['chat', 'Social', CSS.green]];
  const GL = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*?';
  const genPw = (i) => { let s = ''; for (let k = 0; k < 18; k++) s += GL[Math.floor(hash(i * 31 + k, 9) * GL.length)]; return s; };
  const scr = (str, prog, seed, tt) => { let s = ''; for (let k = 0; k < str.length; k++) s += hash(k, seed) < prog ? str[k] : GL[Math.floor(hash(k + seed * 7, Math.floor(tt * 24)) * GL.length)]; return s; };
  const sparks = new Pts(120); G.add(sparks.obj);

  habit(T(.4), T(16.6), 1, 'Use strong, unique passwords', 'Long <strong>passphrases</strong> beat short, tricky ones. A <strong>password manager</strong> creates and remembers a different one for every account.');

  return (lt) => {
    viewShift = .14; redAmt = 0; gridOn = 1;
    const appear = easeBack(range(lt, .5, 1.5));
    lock.scale.setScalar(Math.max(.001, appear));
    lock.rotation.y = Math.sin(lt * .5) * .35 + .25; lock.position.y = -.3 + Math.sin(lt * 1.1) * .07;
    panelM.scale.setScalar(Math.max(.001, easeBack(range(lt, .9, 1.8)))); panelBack.scale.copy(panelM.scale);
    // typing state
    let text = '', strength = 0, crack = '', mode = 'pw';
    const tw1 = range(lt, 1.8, 3.0), del = range(lt, 5.0, 5.6), tw2 = range(lt, 5.8, 9.4);
    if (lt < 5.0) text = weak.slice(0, Math.round(tw1 * weak.length));
    else if (lt < 5.8) text = weak.slice(0, Math.round((1 - del) * weak.length));
    else text = strong.slice(0, Math.round(tw2 * strong.length));
    const L = text.length;
    strength = lt < 5.8 ? (L ? .12 : 0) : clamp(L / 24);
    crack = !L ? '—' : lt < 5.8 ? 'Instantly' : L < 10 ? 'Minutes' : L < 16 ? 'Months' : L < 22 ? 'Thousands of years' : 'Centuries';
    const col = strength < .3 ? CSS.red : strength < .7 ? CSS.amber : CSS.green;
    const mgr = range(lt, 10.6, 11.2);
    panel.draw((c, w, h) => {
      c.fillStyle = 'rgba(6,14,30,.86)'; c.beginPath(); c.roundRect(0, 0, w, h, 40); c.fill();
      c.strokeStyle = hexA(CSS.cyan, .55); c.lineWidth = 4; c.beginPath(); c.roundRect(2, 2, w - 4, h - 4, 38); c.stroke();
      c.globalAlpha = 1 - mgr;
      if (mgr < 1) {
        c.textAlign = 'left'; c.font = '700 30px Mono'; c.fillStyle = CSS.dim; c.fillText('CREATE PASSWORD', 70, 100);
        c.fillStyle = 'rgba(255,255,255,.06)'; c.strokeStyle = hexA(col, .9); c.lineWidth = 3; c.beginPath(); c.roundRect(64, 140, w - 128, 130, 22); c.fill(); c.stroke();
        c.font = (L > 20 ? '600 46px' : '600 64px') + ' Mono'; c.fillStyle = '#fff'; c.fillText(text, 96, 225 - (L > 20 ? -4 : 0));
        const tw = c.measureText(text).width; if (Math.floor(lt * 2.5) % 2 === 0) { c.fillStyle = CSS.cyan; c.fillRect(100 + tw, 172, 4, 68); }
        c.fillStyle = 'rgba(255,255,255,.08)'; c.beginPath(); c.roundRect(64, 320, w - 128, 22, 11); c.fill();
        c.fillStyle = col; c.shadowColor = col; c.shadowBlur = 18; c.beginPath(); c.roundRect(64, 320, (w - 128) * strength, 22, 11); c.fill(); c.shadowBlur = 0;
        c.font = '500 32px Inter'; c.fillStyle = CSS.dim; c.fillText('Time to crack', 70, 440);
        c.font = '800 66px Inter'; c.fillStyle = col; c.shadowColor = col; c.shadowBlur = 20; c.fillText(crack, 70, 520); c.shadowBlur = 0;
        c.font = '600 30px Inter'; c.textAlign = 'right'; c.fillStyle = col; c.fillText(strength < .3 ? (L ? 'Very weak' : '') : strength < .7 ? 'Getting there' : 'Strong', w - 70, 440);
      }
      c.globalAlpha = mgr;
      if (mgr > 0) {
        c.textAlign = 'left'; c.font = '700 30px Mono'; c.fillStyle = CSS.dim; c.fillText('PASSWORD MANAGER', 140, 100);
        icon(c, 'key', 92, 90, 26, CSS.cyan, 8, 12);
        accounts.forEach(([ic, name, ac], i) => {
          const y = 150 + i * 118, rp = range(lt, 11.4 + i * .55, 12.4 + i * .55);
          c.globalAlpha = mgr * easeOut(range(lt, 11.0 + i * .4, 11.5 + i * .4));
          c.fillStyle = 'rgba(255,255,255,.05)'; c.beginPath(); c.roundRect(64, y, w - 128, 96, 20); c.fill();
          icon(c, ic, 116, y + 48, 26, ac, 8, 10);
          c.font = '600 34px Inter'; c.fillStyle = '#e8f3ff'; c.fillText(name, 160, y + 60);
          c.font = '500 30px Mono'; c.fillStyle = rp >= 1 ? '#bff7e3' : '#8fb3cc'; c.fillText(scr(genPw(i), rp, i + 1, lt), 380, y + 59);
          if (rp >= 1) { icon(c, 'check', w - 110, y + 48, 18, CSS.green, 10, 14); }
        });
      }
      c.globalAlpha = 1;
    });
    // lock open / close
    const open = easeBack(range(lt, 3.3, 3.8)) * (1 - easeIO(range(lt, 9.5, 10.0)));
    shPivot.position.y = .9 + open * .5; shPivot.rotation.y = -open * .9;
    const isRed = lt > 3.2 && lt < 9.6;
    const c1 = isRed ? COL.red : lt >= 9.6 ? COL.green : COL.cyan;
    lockAura.material.uniforms.uColor.value.set(c1);
    lockAura.material.uniforms.uInt.value = 1 + 2 * pulse(lt, 3.4, .5) + 2.5 * pulse(lt, 9.9, .6);
    kh.material.color.copy(glow(c1, 2.4));
    ring.material.color.copy(glow(c1, 2.5)); ring.material.opacity = .9;
    const rp = ((lt - 9.8) % 1.6) / 1.6; ring2.material.color.copy(glow(c1, 2.5)); ring2.scale.setScalar(1 + rp * 1.4); ring2.material.opacity = lt > 9.8 ? (1 - rp) * .8 : 0;
    // celebration sparks on close
    for (let i = 0; i < 120; i++) {
      const life = clamp((lt - 9.9) / 1.4); const v = new THREE.Vector3(hash(i, 1) - .5, hash(i, 2) * .9, hash(i, 3) - .5).normalize().multiplyScalar(1 + hash(i, 4) * 2.5);
      sparks.set(i, lock.position.x + v.x * easeOut(life), lock.position.y + .9 + v.y * easeOut(life) - life * life * .8, v.z * easeOut(life), .08, lt > 9.9 ? (1 - life) : 0, glow(i % 3 ? COL.green : COL.white, 2.5));
    }
    sparks.commit();
    const a = lerp(.32, .1, easeIO(range(lt, 0, 17)));
    cam(Math.sin(a) * 12 + 1, 1.4 + Math.sin(lt * .3) * .2, Math.cos(a) * 12, 1.1, .2, 0);
  };
});

// ═════════════════════════════════════════════ SCENE 4 · TWO-FACTOR (64–79)
defineScene('mfa', 64, 79, (G, T0) => {
  const T = x => T0 + x;
  const C = new THREE.Group(); C.position.set(.2, .2, 0); G.add(C);
  const gem = new THREE.Mesh(new THREE.OctahedronGeometry(.75, 0), new THREE.MeshPhysicalMaterial({ color: 0x0b1a33, emissive: glow(COL.cyan, .6), metalness: .3, roughness: .1, clearcoat: 1, flatShading: true })); C.add(gem);
  const gemGlow = new THREE.Mesh(new THREE.SphereGeometry(1.0, 32, 16), fresnelMat(COL.cyan, { power: 2, intensity: 1.2 })); C.add(gemGlow);
  const userTile = makeTile('user', CSS.cyan, .7); userTile.position.y = 1.3; C.add(userTile);
  const L1 = new THREE.Group(), L2 = new THREE.Group(); C.add(L1, L2);
  const l1w = new THREE.Mesh(new THREE.IcosahedronGeometry(3.2, 2), new THREE.MeshBasicMaterial({ color: glow(COL.cyan, 1.4), wireframe: true, transparent: true, opacity: .35, blending: THREE.AdditiveBlending, depthWrite: false })); L1.add(l1w);
  const l1f = new THREE.Mesh(new THREE.SphereGeometry(3.2, 64, 32), fresnelMat(COL.cyan, { power: 2.4, intensity: 1.1 })); L1.add(l1f);
  const l2w = new THREE.Mesh(new THREE.IcosahedronGeometry(2.1, 3), new THREE.MeshBasicMaterial({ color: glow(COL.violet, 1.8), wireframe: true, transparent: true, opacity: .5, blending: THREE.AdditiveBlending, depthWrite: false })); L2.add(l2w);
  const l2f = new THREE.Mesh(new THREE.SphereGeometry(2.1, 64, 32), fresnelMat(COL.violet, { power: 2, intensity: 1.4 })); L2.add(l2f);
  const a1 = new THREE.Object3D(); a1.position.set(-1.7, 2.75, 0); L1.add(a1);
  const a2 = new THREE.Object3D(); a2.position.set(.8, -1.9, .4); L2.add(a2);

  // phone with code
  const phone = new THREE.Group(); phone.position.set(5.0, .2, .8); G.add(phone);
  phone.add(new THREE.Mesh(new RoundedBoxGeometry(1.5, 3.0, .14, 6, .18), metalMat));
  const pct = canvasTex(400, 800); const pScr = texPlane(pct, 1.38, { intensity: 1.3 }); pScr.position.z = .075; phone.add(pScr);

  // attacker & user orbs
  const mkOrb = (hex) => { const o = new THREE.Group(); o.add(new THREE.Mesh(new THREE.SphereGeometry(.2, 24, 12), basicGlow(hex, 5))); o.add(new THREE.Mesh(new THREE.SphereGeometry(.45, 24, 12), fresnelMat(hex, { power: 1.5, intensity: 1.5 }))); G.add(o); return o; };
  const atk = mkOrb(COL.red), usr = mkOrb(COL.green);
  const atkKey = makeTile('key', CSS.red, .6); atk.add(atkKey); atkKey.position.set(0, .75, 0);
  const trail = new Pts(60 * 2); G.add(trail.obj);
  const burst = new Pts(140); G.add(burst.obj);
  const path = (u) => { // attacker path: in from the left, hit L2, bounce out
    const P0 = new THREE.Vector3(-3, 9, 1), hit = new THREE.Vector3(-1.2, 1.7, .25).add(C.position), P2 = new THREE.Vector3(-2.5, 8, 4);
    return u < .6 ? P0.clone().lerp(hit, easeIn(u / .6) * .3 + (u / .6) * .7) : hit.clone().lerp(P2, easeOut((u - .6) / .4));
  };
  const hitPt = new THREE.Vector3(-1.2, 1.7, .25).add(C.position);

  habit(T(.4), T(14.6), 2, 'Turn on two-factor authentication', 'Add a second key: a <strong>code on your phone</strong> or a security key. Even a <strong>stolen password</strong> is no longer enough.');
  tag(T(2.0), T(5.2), 'cyan', 'Lock 1 · Password', a1, { len: 60 });
  tag(T(3.0), T(5.2), 'violet', 'Lock 2 · Code on your phone', a2, { len: 60, side: 'down' });
  tag(T(6.1), T(7.6), 'red', 'Stolen password ✓', atk, { len: 70 });
  tag(T(7.7), T(10.6), 'red', 'Blocked — no code', () => hitPt, { len: 90 });
  tag(T(12.3), T(14.4), 'green', 'Access granted — it’s really you', () => C.position.clone().add(new THREE.Vector3(0, 1.9, 0)), { len: 70 });

  const tmp = new THREE.Vector3();
  return (lt) => {
    viewShift = .14; redAmt = 0; gridOn = 1;
    C.scale.setScalar(Math.max(.001, easeBack(range(lt, .4, 1.4))));
    gem.rotation.set(lt * .4, lt * .7, 0); userTile.lookAt(camera.position);
    const s1 = easeBack(range(lt, 1.6, 2.4)), s2 = easeBack(range(lt, 2.6, 3.4));
    L1.scale.setScalar(Math.max(.001, s1)); L2.scale.setScalar(Math.max(.001, s2));
    L1.rotation.y = lt * .12; L2.rotation.y = -lt * .18; L2.rotation.x = lt * .05;
    // attacker
    const au = range(lt, 5.2, 9.4); atk.visible = lt > 5.2 && lt < 9.4;
    atk.position.copy(path(au)); atkKey.lookAt(camera.position);
    const pass1 = pulse(lt, 6.55, .5), hit = pulse(lt, 7.7, .55);
    l1f.material.uniforms.uColor.value.set(COL.cyan).lerp(new THREE.Color(COL.red), pass1 * .8);
    l1f.material.uniforms.uInt.value = 1.1 + pass1 * 1.2 + pulse(lt, 11.4, .5) * 2;
    l2f.material.uniforms.uInt.value = 1.4 + hit * 4 + pulse(lt, 12.0, .5) * 2.5;
    l2f.material.uniforms.uColor.value.set(COL.violet).lerp(new THREE.Color(COL.green), pulse(lt, 12.0, .6));
    l2w.material.opacity = .5 + hit * .5;
    for (let i = 0; i < 60; i++) { const u = au - i * .004; const p = path(clamp(u)); trail.set(i, p.x, p.y, p.z, .3 * (1 - i / 60), atk.visible ? (1 - i / 60) * .8 : 0, glow(COL.red, 2.2)); }
    // user
    const uu = easeIO(range(lt, 10.4, 12.3)); usr.visible = lt > 10.2 && lt < 12.5;
    tmp.copy(phone.position).lerp(C.position, uu); tmp.y += Math.sin(uu * Math.PI) * 1.2; usr.position.copy(tmp);
    for (let i = 0; i < 60; i++) { const u2 = clamp(uu - i * .006); const p = phone.position.clone().lerp(C.position, u2); p.y += Math.sin(u2 * Math.PI) * 1.2; trail.set(60 + i, p.x, p.y, p.z, .26 * (1 - i / 60), usr.visible ? (1 - i / 60) * .8 : 0, glow(COL.green, 2.2)); }
    trail.commit();
    gemGlow.material.uniforms.uColor.value.set(lt > 12.2 ? COL.green : COL.cyan);
    gemGlow.material.uniforms.uInt.value = 1.2 + pulse(lt, 12.3, .6) * 3;
    gem.material.emissive.copy(glow(lt > 12.2 ? COL.green : COL.cyan, .6));
    // burst at hit
    for (let i = 0; i < 140; i++) {
      const life = clamp((lt - 7.7) / 1.1); const v = new THREE.Vector3(hash(i, 1) - .9, hash(i, 2) - .5, hash(i, 3) - .5).normalize().multiplyScalar(.6 + hash(i, 4) * 2.2);
      burst.set(i, hitPt.x + v.x * easeOut(life), hitPt.y + v.y * easeOut(life), hitPt.z + v.z * easeOut(life), .09, lt > 7.7 ? (1 - life) : 0, glow(i % 2 ? COL.red : COL.violet, 2.8));
    }
    burst.commit();
    // phone
    phone.scale.setScalar(Math.max(.001, easeBack(range(lt, 3.4, 4.3))));
    phone.rotation.y = -.35 + Math.sin(lt * .6) * .1; phone.position.y = .2 + Math.sin(lt * 1.2) * .08;
    const codeT = range(lt, 10.0, 10.6);
    pct.draw((c, w, h) => {
      const g = c.createLinearGradient(0, 0, 0, h); g.addColorStop(0, '#0b1a3a'); g.addColorStop(1, '#140a33'); c.fillStyle = g; c.beginPath(); c.roundRect(0, 0, w, h, 46); c.fill();
      icon(c, 'shield', w / 2, 170, 60, CSS.violet, 8, 18);
      c.textAlign = 'center'; c.font = '600 30px Inter'; c.fillStyle = CSS.dim; c.fillText('Your sign-in code', w / 2, 300);
      c.font = '700 74px Mono'; c.fillStyle = '#fff'; c.shadowColor = CSS.violet; c.shadowBlur = 20; c.fillText('482 915', w / 2, 400); c.shadowBlur = 0;
      const rem = 1 - ((lt * .08) % 1); c.strokeStyle = 'rgba(255,255,255,.12)'; c.lineWidth = 10; c.beginPath(); c.arc(w / 2, 520, 44, 0, Math.PI * 2); c.stroke();
      c.strokeStyle = CSS.violet; c.beginPath(); c.arc(w / 2, 520, 44, -Math.PI / 2, -Math.PI / 2 + rem * Math.PI * 2); c.stroke();
      c.font = '600 26px Inter'; c.fillStyle = '#e8f3ff'; c.fillText(Math.ceil(rem * 30) + 's', w / 2, 530);
      c.globalAlpha = codeT; c.fillStyle = hexA(CSS.green, .2); c.strokeStyle = CSS.green; c.lineWidth = 3; c.beginPath(); c.roundRect(60, 620, w - 120, 90, 45); c.fill(); c.stroke();
      c.font = '700 32px Inter'; c.fillStyle = '#bff7e3'; c.fillText('Code sent ✓', w / 2, 677); c.globalAlpha = 1;
    });
    const a = lerp(-.05, .25, easeIO(range(lt, 0, 15)));
    cam(Math.sin(a) * 14.5 + .3, 1.8, Math.cos(a) * 14.5, .5, .2, 0);
  };
});

// ═════════════════════════════════════════════ SCENE 5 · PHISHING (79–95)
defineScene('phish', 79, 95, (G, T0) => {
  const T = x => T0 + x;
  const envG = new THREE.Group(); G.add(envG);
  const paper = new THREE.MeshStandardMaterial({ color: 0x9fb0c8, roughness: .6, metalness: 0, side: THREE.DoubleSide });
  const paper2 = new THREE.MeshStandardMaterial({ color: 0x8395b0, roughness: .6, metalness: 0, side: THREE.DoubleSide });
  const back = new THREE.Mesh(new THREE.BoxGeometry(3.4, 2.2, .04), paper); envG.add(back);
  const pocket = new THREE.Shape([[-1.7, -1.1], [1.7, -1.1], [1.7, .55], [0, -.25], [-1.7, .55]].map(([x, y]) => new THREE.Vector2(x, y)));
  const pk = new THREE.Mesh(new THREE.ShapeGeometry(pocket), paper2); pk.position.z = .06; envG.add(pk);
  const flapP = new THREE.Group(); flapP.position.set(0, 1.1, .05); envG.add(flapP);
  const flap = new THREE.Mesh(new THREE.ShapeGeometry(new THREE.Shape([new THREE.Vector2(-1.7, 0), new THREE.Vector2(1.7, 0), new THREE.Vector2(0, -1.3)])), paper); flapP.add(flap);
  const seal = new THREE.Mesh(new THREE.CircleGeometry(.2, 32), basicGlow(COL.red, 2.5)); seal.position.set(0, -1.15, .01); flapP.add(seal);
  const envGlow = new THREE.Mesh(new THREE.PlaneGeometry(4.6, 3.4), new THREE.MeshBasicMaterial({ map: glowTex, color: glow(COL.cyan, .3), transparent: true, blending: THREE.AdditiveBlending, depthWrite: false })); envGlow.position.z = -.2; envG.add(envGlow);

  // letter (email)
  const letter = new THREE.Group(); G.add(letter);
  const lct = canvasTex(900, 1180);
  const LW = 3.3, LH = LW * 1180 / 900;
  const lm = texPlane(lct, LW, { intensity: .72 }); letter.add(lm);
  const red = new THREE.Mesh(new THREE.PlaneGeometry(LW, LH), new THREE.MeshBasicMaterial({ color: glow(COL.red, 1), transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false })); red.position.z = .01; letter.add(red);
  const scan = new THREE.Mesh(new THREE.PlaneGeometry(LW * 1.1, .05), basicGlow(COL.cyan, 5)); scan.position.z = .03; letter.add(scan);
  const scanGlow = new THREE.Mesh(new THREE.PlaneGeometry(LW * 1.1, .6), new THREE.MeshBasicMaterial({ map: glowTex, color: glow(COL.cyan, 1), transparent: true, blending: THREE.AdditiveBlending, depthWrite: false })); scanGlow.position.z = .02; letter.add(scanGlow);
  const px = (x, y) => new THREE.Vector3((x / 900 - .5) * LW, (.5 - y / 1180) * LH, .05);
  const flagSpots = [px(560, 205), px(450, 330), px(450, 610), px(450, 905)];
  const flags = flagSpots.map(p => { const o = new THREE.Object3D(); o.position.copy(p); letter.add(o);
    const r = new THREE.Mesh(new THREE.RingGeometry(.15, .2, 48), basicGlow(COL.red, 3.5)); r.position.copy(p); letter.add(r); o.userData.ring = r; return o; });
  const stamp = makeText('PHISHING', { font: '900 120px Inter', color: '#ff3b62', width: 2.3, glowCol: '#ff3b62', intensity: 2 }); stamp.position.z = .08; stamp.rotation.z = .2; letter.add(stamp);
  const shards = new Pts(1600); G.add(shards.obj);
  const okTile = makeTile('shield', CSS.green, 1.6); G.add(okTile);

  const drawLetter = () => lct.draw((c, w, h) => {
    c.fillStyle = '#f4f7fc'; c.beginPath(); c.roundRect(0, 0, w, h, 30); c.fill();
    c.fillStyle = '#e3e9f3'; c.beginPath(); c.roundRect(0, 0, w, 120, [30, 30, 0, 0]); c.fill();
    c.fillStyle = '#ff5f57'; c.beginPath(); c.arc(50, 60, 12, 0, 7); c.fill(); c.fillStyle = '#febc2e'; c.beginPath(); c.arc(88, 60, 12, 0, 7); c.fill(); c.fillStyle = '#28c840'; c.beginPath(); c.arc(126, 60, 12, 0, 7); c.fill();
    c.font = '600 30px Inter'; c.fillStyle = '#5b6b82'; c.fillText('Inbox', 170, 71);
    c.fillStyle = '#c6d2e3'; c.beginPath(); c.arc(84, 205, 40, 0, 7); c.fill(); c.font = '800 36px Inter'; c.fillStyle = '#fff'; c.textAlign = 'center'; c.fillText('MB', 84, 218); c.textAlign = 'left';
    c.font = '700 32px Inter'; c.fillStyle = '#1b2638'; c.fillText('MyBank Security', 145, 195);
    c.font = '500 26px Mono'; c.fillStyle = '#7a879b'; c.fillText('<alert@mybank-secure-verify.co>', 145, 232);
    c.font = '800 38px Inter'; c.fillStyle = '#c4122f'; c.fillText('URGENT: Account suspended!', 50, 335);
    c.fillStyle = '#e1e7f0'; c.fillRect(50, 375, w - 100, 3);
    c.font = '400 30px Inter'; c.fillStyle = '#2d3a4f';
    ['Dear Customer,', '', 'We detected unusual activity. Your account', 'will be CLOSED in 24 hours.', '', 'To keep access, confirm your password', 'and card number immediately:'].forEach((l, i) => c.fillText(l, 50, 440 + i * 44));
    c.fillStyle = '#c4122f'; c.beginPath(); c.roundRect(240, 790, 420, 96, 48); c.fill(); c.font = '800 36px Inter'; c.fillStyle = '#fff'; c.textAlign = 'center'; c.fillText('VERIFY NOW', 450, 850);
    c.font = '500 24px Mono'; c.fillStyle = '#3a6fd8'; c.fillText('http://mybank.account-verify.co/login', 450, 935);
    c.textAlign = 'left'; c.font = '400 24px Inter'; c.fillStyle = '#93a0b4'; c.fillText('MyBank Customer Team', 50, 1060); c.fillText('Do not reply to this message.', 50, 1100);
  });
  drawLetter();

  habit(T(.4), T(15.6), 3, 'Think before you click', 'Scams create <strong>urgency</strong> and fake look-alike links. <strong>Check the sender</strong>, never share passwords or codes — and when in doubt, go to the official app or website yourself.');
  tag(T(6.6), T(11.9), 'red', 'Look-alike sender', flags[0], { len: 60 });
  tag(T(7.3), T(11.9), 'red', 'Urgency &amp; threats', flags[1], { len: 50, dx: 0 });
  tag(T(8.0), T(11.9), 'red', 'Asks for your password', flags[2], { len: 50 });
  tag(T(8.7), T(11.9), 'red', 'Fake link', flags[3], { len: 50, side: 'down' });
  tag(T(13.8), T(15.6), 'green', 'Report it &amp; delete it', okTile, { len: 110 });

  const sh = []; for (let i = 0; i < 1600; i++) sh.push([R(-.5, .5) * LW, R(-.5, .5) * LH, R(-1, 1), R(.5, 1)]);
  return (lt) => {
    viewShift = .14; gridOn = 1;
    redAmt = .55 * easeIO(range(lt, 10.4, 11)) * (1 - easeIO(range(lt, 12.5, 13.6)));
    // envelope flight
    const fl = easeOut(range(lt, 0, 2.0));
    envG.position.set(lerp(8, 0, fl), lerp(3, -.6, fl) - easeIn(range(lt, 4.4, 5.6)) * 6, lerp(-6, 0, fl));
    envG.rotation.set(lerp(.8, -.15, fl), lerp(-2.6, .15, fl), lerp(.5, 0, fl));
    envG.visible = lt < 5.6;
    flapP.rotation.x = -Math.PI * .92 * easeIO(range(lt, 2.0, 2.9));
    seal.visible = lt < 2.4;
    // letter
    const rise = easeIO(range(lt, 2.8, 3.8)), forward = easeIO(range(lt, 3.8, 5.0));
    letter.visible = lt > 2.8 && lt < 13.6;
    const lp = new THREE.Vector3(0, -.6 + rise * 2.4, .02).applyEuler(envG.rotation).add(envG.position.clone().setY(-.6));
    letter.position.copy(lp).lerp(new THREE.Vector3(.9, .35, 1.2), forward);
    letter.rotation.set(lerp(-.15, -.04, forward), lerp(.15, -.08, forward) + Math.sin(lt * .6) * .04 * forward, 0);
    letter.scale.setScalar(lerp(.88, 1.0, forward));
    lm.visible = lt < 12.3;
    // scan
    const sp = range(lt, 5.1, 6.5); scan.visible = scanGlow.visible = sp > 0 && sp < 1;
    scan.position.y = scanGlow.position.y = lerp(LH / 2, -LH / 2, sp);
    flags.forEach((f, i) => { const r = f.userData.ring; const p = easeBack(range(lt, 6.6 + i * .7, 7.1 + i * .7)); r.scale.setScalar(Math.max(.001, p * (1 + .15 * Math.sin(lt * 6 + i))) * (1 - easeIn(range(lt, 11.8, 12.2)))); });
    // stamp
    const st = range(lt, 10.4, 10.75);
    stamp.visible = lt > 10.4 && lt < 12.3; stamp.scale.setScalar(lerp(2.6, 1, easeIn(st)));
    stamp.material.opacity = easeOut(st);
    red.material.opacity = .22 * easeOut(range(lt, 10.5, 11)) * (lt < 12.3 ? 1 : 0);
    // shatter
    const sl = range(lt, 12.25, 14.2);
    for (let i = 0; i < 1600; i++) {
      const [x, y, z, s] = sh[i];
      const loc = new THREE.Vector3(x + x * sl * 2.2 * s, y + y * sl * 1.6 * s + sl * sl * 1.2, .05 + z * sl * 4).applyEuler(letter.rotation).multiplyScalar(letter.scale.x).add(letter.position);
      shards.set(i, loc.x, loc.y, loc.z, .05 + .04 * s, lt > 12.25 ? (1 - sl) * .9 : 0, glow(i % 3 ? COL.red : COL.white, i % 3 ? 2.2 : 1.6));
    }
    shards.commit();
    okTile.position.set(.9, .5, 1); okTile.scale.setScalar(Math.max(.001, easeBack(range(lt, 13.3, 14.1)))); okTile.rotation.y = Math.sin(lt * 1.2) * .3; okTile.visible = lt > 13.2;
    const a = lerp(.2, -.05, easeIO(range(lt, 0, 16)));
    cam(Math.sin(a) * 9.5 + .4, .9, Math.cos(a) * 9.5, .4, .25, 0);
  };
});

// ═════════════════════════════════════════════ SCENE 6 · UPDATES (95–108)
defineScene('updates', 95, 108, (G, T0) => {
  G.position.x = .4; G.scale.setScalar(.88);
  const T = x => T0 + x;
  const COLS = 11, ROWS = 7, dx = .93, dy = .8;
  const cells = []; for (let r = 0; r < ROWS; r++) for (let c = 0; c < COLS; c++) cells.push(new THREE.Vector3((c - (COLS - 1) / 2) * dx + (r % 2 ? dx / 2 : 0), (r - (ROWS - 1) / 2) * dy, 0));
  const holes = [17, 25, 38, 41, 52, 58, 30];
  const hexGeo = new THREE.CylinderGeometry(.5, .5, .3, 6); hexGeo.rotateX(Math.PI / 2);
  const faceGeo = new THREE.CylinderGeometry(.42, .42, .02, 6); faceGeo.rotateX(Math.PI / 2);
  const hexes = new THREE.InstancedMesh(hexGeo, new THREE.MeshPhysicalMaterial({ color: 0x0d1a2e, metalness: .7, roughness: .25, clearcoat: 1 }), cells.length);
  const faces = new THREE.InstancedMesh(faceGeo, new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: .9 }), cells.length);
  const wall = new THREE.Group(); wall.add(hexes, faces); G.add(wall);
  wall.rotation.y = -.25;
  const holeRings = holes.map(i => { const m = new THREE.Mesh(new THREE.RingGeometry(.36, .46, 6), basicGlow(COL.red, 3.5)); m.rotation.z = Math.PI / 6 * 0; m.position.copy(cells[i]).setZ(.16); wall.add(m); const gl = new THREE.Mesh(new THREE.PlaneGeometry(1.6, 1.6), new THREE.MeshBasicMaterial({ map: glowTex, color: glow(COL.red, 1.2), transparent: true, blending: THREE.AdditiveBlending, depthWrite: false })); gl.position.copy(cells[i]).setZ(.2); wall.add(gl); return [m, gl]; });
  const atk = new Pts(holes.length * 14); wall.add(atk.obj);
  // update ring
  const ringG = new THREE.Group(); ringG.position.set(4.9, 2.7, 2.6); G.add(ringG);
  const circ = new THREE.CatmullRomCurve3(Array.from({ length: 64 }, (_, i) => { const a = Math.PI / 2 - i / 64 * Math.PI * 2; return new THREE.Vector3(Math.cos(a) * .95, Math.sin(a) * .95, 0); }), true);
  const track = new THREE.Mesh(new THREE.TorusGeometry(.95, .05, 12, 100), new THREE.MeshBasicMaterial({ color: 0x1d2c44 })); ringG.add(track);
  const prog = glowTube(circ, .07, COL.green, 3.2, 200); ringG.add(prog);
  const pct = canvasTex(400, 400); const pm = texPlane(pct, 1.6, { intensity: 1.4 }); pm.position.z = .02; ringG.add(pm);
  const disk = new THREE.Mesh(new THREE.CircleGeometry(1.15, 64), new THREE.MeshBasicMaterial({ color: 0x07101f, transparent: true, opacity: .8 })); disk.position.z = -.05; ringG.add(disk);
  const patches = holes.map(() => { const m = new THREE.Mesh(hexGeo, new THREE.MeshPhysicalMaterial({ color: 0x0b2a22, emissive: glow(COL.green, .9), metalness: .5, roughness: .25, clearcoat: 1 })); wall.add(m); return m; });
  const flash = new Pts(holes.length * 20); wall.add(flash.obj);

  habit(T(.4), T(12.6), 4, 'Keep everything updated', 'Updates <strong>patch the holes</strong> attackers use. Turn on <strong>automatic updates</strong> for your phone, computer, router and apps.');
  tag(T(1.8), T(7.8), 'red', 'Security holes', () => cells[38].clone().setZ(.2).applyMatrix4(wall.matrixWorld), { len: 70, side: 'down' });
  tag(T(9.6), T(12.4), 'green', 'Patched ✓', () => cells[41].clone().setZ(.2).applyMatrix4(wall.matrixWorld), { len: 70, side: 'down' });

  const m4 = new THREE.Matrix4(), q = new THREE.Quaternion(), s = new THREE.Vector3(), p = new THREE.Vector3();
  const holeSet = new Set(holes);
  return (lt) => {
    viewShift = .14; redAmt = 0; gridOn = 1;
    const fill = (i) => easeIO(range(lt, 8.6 + holes.indexOf(i) * .14, 9.3 + holes.indexOf(i) * .14));
    cells.forEach((c, i) => {
      const appear = easeBack(range(lt, .2 + hash(i) * 1.2, .8 + hash(i) * 1.2));
      const isHole = holeSet.has(i);
      const sc = isHole ? 0.0001 : Math.max(.0001, appear);
      p.copy(c); p.z = (1 - appear) * -3 + Math.sin(lt * 1.5 + c.x * .6 + c.y * .4) * .05;
      m4.compose(p, q.identity(), s.setScalar(sc)); hexes.setMatrixAt(i, m4);
      p.z += .16; m4.compose(p, q, s.setScalar(sc)); faces.setMatrixAt(i, m4);
      const wave = .35 + .65 * Math.pow(.5 + .5 * Math.sin(lt * 2.2 - c.x * .8 - c.y * .3), 3);
      const greenBoost = pulse(lt - c.x * .05, 9.8, .8);
      faces.setColorAt(i, glow(COL.cyan, .08 + wave * .42).lerp(glow(COL.green, 1.6), greenBoost));
    });
    hexes.instanceMatrix.needsUpdate = true; faces.instanceMatrix.needsUpdate = true; faces.instanceColor.needsUpdate = true;
    holes.forEach((hi, k) => {
      const f = fill(hi);
      const [ring, gl] = holeRings[k];
      const on = easeOut(range(lt, 1.2, 2)) * (1 - f);
      ring.scale.setScalar(Math.max(.001, on * (1 + .08 * Math.sin(lt * 7 + k)))); gl.material.opacity = on * (.6 + .4 * Math.sin(lt * 5 + k));
      // patch tile flies from ring
      const from = ringG.position.clone(); const wInv = wall.matrixWorld.clone().invert(); from.applyMatrix4(wInv);
      const fp = easeIO(range(lt, 8.6 + k * .14, 9.3 + k * .14));
      patches[k].position.copy(from).lerp(cells[hi], fp); patches[k].position.z += Math.sin(fp * Math.PI) * 1.5;
      patches[k].scale.setScalar(Math.max(.001, fp > 0 ? lerp(.3, 1, fp) : 0)); patches[k].rotation.z = (1 - fp) * 3;
      patches[k].material.emissive.copy(glow(COL.green, .25 + pulse(lt, 9.4 + k * .14, .5) * 2.5));
      for (let j = 0; j < 14; j++) {
        const u = ((lt * .55 + j / 14 + k * .21) % 1);
        const z = lerp(-7, 4, u);
        const block = lt > 9.3 + k * .14;
        const zz = block ? Math.min(z, -.25) : z;
        const spread = Math.max(0, -zz) * .12;
        const al = (block ? (z > -.25 ? 0 : 1) : 1) * Math.sin(u * Math.PI) * easeOut(range(lt, 1, 2)) * (1 - easeIn(range(lt, 11.5, 12.5)));
        atk.set(k * 14 + j, cells[hi].x + Math.sin(j * 3.1) * spread, cells[hi].y + Math.cos(j * 2.3) * spread, zz, .14, al, glow(COL.red, 2.6));
      }
      for (let j = 0; j < 20; j++) { const life = clamp((lt - 9.3 - k * .14) / .9); const a = j / 20 * Math.PI * 2; flash.set(k * 20 + j, cells[hi].x + Math.cos(a) * life * 1.2, cells[hi].y + Math.sin(a) * life * 1.2, .3, .1, life > 0 && life < 1 ? 1 - life : 0, glow(COL.green, 2.6)); }
    });
    atk.commit(); flash.commit();
    // ring progress
    ringG.scale.setScalar(.8 * Math.max(.001, easeBack(range(lt, 3.0, 3.8)) * (1 - easeIn(range(lt, 11.8, 12.6)))));
    ringG.lookAt(camera.position);
    const pr = easeIO(range(lt, 3.8, 8.4));
    prog.userData.setProgress(pr); prog.visible = pr > 0.002;
    pct.draw((c, w, h) => {
      c.textAlign = 'center'; c.fillStyle = '#fff'; c.font = '800 96px Inter'; c.shadowColor = CSS.green; c.shadowBlur = 14;
      if (pr < 1) { c.fillText(Math.round(pr * 100) + '%', w / 2, h / 2 + 22); c.shadowBlur = 0; c.font = '600 30px Inter'; c.fillStyle = CSS.dim; c.fillText('Updating…', w / 2, h / 2 + 80); }
      else { icon(c, 'check', w / 2, h / 2 - 10, 60, CSS.green, 12, 20); c.shadowBlur = 0; c.font = '700 30px Inter'; c.fillStyle = '#bff7e3'; c.fillText('Up to date', w / 2, h / 2 + 90); }
    });
    const a = lerp(.22, .02, easeIO(range(lt, 0, 13)));
    cam(Math.sin(a) * 12.5 + .8, 1.2, Math.cos(a) * 12.5, .8, .25, 0);
  };
});

// ═════════════════════════════════════════════ SCENE 7 · BACKUPS (108–122)
defineScene('backup', 108, 122, (G, T0) => {
  G.position.x = 1.3;
  const T = x => T0 + x;
  // laptop
  const laptop = new THREE.Group(); laptop.position.set(-2.4, -1.4, .6); laptop.rotation.y = .35; G.add(laptop);
  laptop.add(new THREE.Mesh(new RoundedBoxGeometry(3.0, .12, 2.0, 3, .05), metalMat));
  const hinge = new THREE.Group(); hinge.position.set(0, .06, -1.0); laptop.add(hinge);
  const lid = new THREE.Mesh(new RoundedBoxGeometry(3.0, 1.95, .08, 3, .04), metalMat); lid.position.set(0, .98, 0); hinge.add(lid);
  const lsc = canvasTex(1024, 640); const lscM = texPlane(lsc, 2.8, { intensity: 1.2 }); lscM.position.set(0, .98, .045); hinge.add(lscM);
  hinge.rotation.x = -.18;
  // data cubes
  const mkData = (hex) => {
    const g = new THREE.Group();
    const inner = new THREE.InstancedMesh(new RoundedBoxGeometry(.2, .2, .2, 1, .03), new THREE.MeshBasicMaterial({ color: 0xffffff }), 27);
    let k = 0; const m = new THREE.Matrix4(); for (let x = -1; x <= 1; x++) for (let y = -1; y <= 1; y++) for (let z = -1; z <= 1; z++) { m.makeTranslation(x * .26, y * .26, z * .26); inner.setMatrixAt(k, m); inner.setColorAt(k++, glow(hex, .9)); }
    g.add(inner);
    const shell = new THREE.Mesh(new THREE.BoxGeometry(.95, .95, .95), fresnelMat(hex, { power: 1.4, intensity: .9, base: .03 })); g.add(shell);
    const edges = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(.95, .95, .95)), new THREE.LineBasicMaterial({ color: glow(hex, 2.5) })); g.add(edges);
    g.userData = { inner, shell, edges };
    G.add(g); return g;
  };
  const setDataColor = (d, hex, k = .9) => { for (let i = 0; i < 27; i++) d.userData.inner.setColorAt(i, glow(hex, k * (.8 + .4 * hash(i)))); d.userData.inner.instanceColor.needsUpdate = true; d.userData.shell.material.uniforms.uColor.value.set(hex); d.userData.edges.material.color.copy(glow(hex, 2.5)); };
  const orig = mkData(COL.cyan), copyA = mkData(COL.cyan), copyB = mkData(COL.cyan);
  // external drive
  const drive = new THREE.Group(); drive.position.set(1.7, -2.1, 2.2); G.add(drive);
  drive.add(new THREE.Mesh(new RoundedBoxGeometry(1.5, .42, 1.0, 4, .12), darkMetal));
  const led = new THREE.Mesh(new THREE.BoxGeometry(.9, .04, .02), basicGlow(COL.cyan, 3)); led.position.set(0, 0, .51); drive.add(led);
  // cloud
  const cloud = new THREE.Group(); cloud.position.set(3.6, 2.4, -2.5); G.add(cloud);
  const cm = fresnelMat(COL.violet, { power: 1.8, intensity: 1.3, base: .04 });
  [[0, 0, 0, 1], [-1, -.3, .1, .72], [1.05, -.28, .05, .75], [-.5, .45, -.1, .7], [.55, .4, -.1, .68]].forEach(([x, y, z, r]) => { const m = new THREE.Mesh(new THREE.SphereGeometry(r, 36, 20), cm); m.position.set(x, y, z); cloud.add(m); });
  // ransomware
  const rans = makeTile('lock', CSS.red, .9); G.add(rans);
  const ransOrb = new THREE.Group(); ransOrb.add(new THREE.Mesh(new THREE.SphereGeometry(.18, 20, 10), basicGlow(COL.red, 5))); ransOrb.add(new THREE.Mesh(new THREE.SphereGeometry(.42, 20, 10), fresnelMat(COL.red, { power: 1.5, intensity: 1.5 }))); G.add(ransOrb);
  const beam = new Pts(90); G.add(beam.obj);
  const big = canvasTex(900, 300); const bigM = texPlane(big, 3.6, { intensity: 1.5 }); bigM.position.set(.2, 3.2, -.5); G.add(bigM);

  habit(T(.4), T(13.6), 5, 'Back up your data: 3-2-1', '<strong>3 copies</strong> of what matters, on <strong>2 kinds</strong> of storage, <strong>1 kept off-site</strong> (like the cloud). Then ransomware can’t hold you hostage.');
  const origPos = () => laptop.localToWorld(new THREE.Vector3(0, 1.15, -.9 + .5)).add(new THREE.Vector3(0, 1.3, 0));
  tag(T(2.2), T(6.6), 'cyan', '1 · Your laptop', () => orig.position.clone().add(new THREE.Vector3(0, .6, 0)), { len: 40 });
  tag(T(3.0), T(6.6), 'cyan', '2 · External drive', () => drive.position.clone().add(new THREE.Vector3(0, -.3, 0)), { len: 40, side: 'down' });
  tag(T(3.8), T(6.6), 'violet', '3 · Cloud (off-site)', () => cloud.position.clone().add(new THREE.Vector3(0, 1.0, 0)), { len: 40 });
  tag(T(7.6), T(9.9), 'red', 'Ransomware locks your files', () => orig.position.clone().add(new THREE.Vector3(0, .7, 0)), { len: 50 });
  tag(T(10.6), T(13.4), 'green', 'Restored from backup ✓', () => orig.position.clone().add(new THREE.Vector3(0, .7, 0)), { len: 50 });

  return (lt) => {
    viewShift = .14; gridOn = 1;
    const infected = lt > 8.0 && lt < 11.4;
    redAmt = .45 * easeIO(range(lt, 7.8, 8.4)) * (1 - easeIO(range(lt, 10.6, 11.6)));
    laptop.scale.setScalar(Math.max(.001, easeBack(range(lt, .3, 1.2))));
    hinge.rotation.x = lerp(-1.5, -.18, easeOut(range(lt, .6, 1.6)));
    drive.scale.setScalar(Math.max(.001, easeBack(range(lt, 2.4, 3.1))));
    cloud.scale.setScalar(Math.max(.001, easeBack(range(lt, 3.2, 4.0)))); cm.uniforms.uOpacity.value = 1; cloud.position.y = 2.4 + Math.sin(lt) * .1;
    const op = origPos();
    orig.position.copy(op); orig.position.y += Math.sin(lt * 1.4) * .08; orig.rotation.set(lt * .3, lt * .5, 0);
    orig.scale.setScalar(Math.max(.001, easeBack(range(lt, 1.0, 1.7))));
    const fa = easeIO(range(lt, 2.4, 3.3)), fb = easeIO(range(lt, 3.2, 4.2));
    const dA = drive.position.clone().add(new THREE.Vector3(0, .85, 0)), dB = cloud.position.clone();
    copyA.position.copy(op).lerp(dA, fa); copyA.position.y += Math.sin(fa * Math.PI) * 1.5; copyA.rotation.set(lt * .3, lt * .5 + 1, 0);
    copyB.position.copy(op).lerp(dB, fb); copyB.position.y += Math.sin(fb * Math.PI) * 1.2; copyB.rotation.set(lt * .2, -lt * .4, 0);
    copyA.scale.setScalar(Math.max(.001, fa > 0 ? lerp(1, .75, fa) : 0)); copyB.scale.setScalar(Math.max(.001, fb > 0 ? lerp(1, .8, fb) : 0));
    led.material.color.copy(glow(COL.cyan, 1.5 + 2 * pulse(lt, 3.3, .4) + Math.sin(lt * 4) * .5));
    // ransomware hit
    const ru = range(lt, 6.8, 8.0);
    ransOrb.visible = lt > 6.8 && lt < 8.05;
    ransOrb.position.copy(new THREE.Vector3(-9, 4, 3).lerp(op, easeIn(ru)));
    setDataColor(orig, infected ? COL.red : (lt > 11.3 ? COL.green : COL.cyan), infected ? 1.1 : .9);
    rans.visible = infected; rans.position.copy(orig.position).add(new THREE.Vector3(0, 0, .9)); rans.lookAt(camera.position);
    rans.scale.setScalar(Math.max(.001, easeBack(range(lt, 8.0, 8.5)) * (1 - easeIn(range(lt, 10.9, 11.4)))));
    // restore beam
    const bOn = env(lt, 9.8, 11.6, .4, .4);
    for (let i = 0; i < 90; i++) { const u = ((lt * .9 + i / 90) % 1); const p = dB.clone().lerp(orig.position, u); p.y += Math.sin(u * Math.PI) * 1.0; beam.set(i, p.x, p.y, p.z, .12 * (1 - (i % 3) * .25), bOn * Math.sin(u * Math.PI), glow(COL.green, 2.5)); }
    beam.commit();
    // laptop screen
    lsc.draw((c, w, h) => {
      const g = c.createLinearGradient(0, 0, w, h); g.addColorStop(0, infected ? '#2a0612' : '#0b1a3a'); g.addColorStop(1, infected ? '#14030a' : '#100a2c'); c.fillStyle = g; c.fillRect(0, 0, w, h);
      if (!infected) {
        const names = ['Photos', 'Taxes', 'Family', 'Work', 'School', 'Music', 'Recipes', 'Travel'];
        names.forEach((n, i) => { const x = 90 + (i % 4) * 225, y = 90 + Math.floor(i / 4) * 250; icon(c, 'folder', x + 60, y + 60, 55, lt > 11.3 ? CSS.green : CSS.cyan, 7, 12); c.font = '600 30px Inter'; c.fillStyle = '#e8f3ff'; c.textAlign = 'center'; c.fillText(n, x + 60, y + 165); });
      } else {
        icon(c, 'lock', w / 2, 200, 90, CSS.red, 8, 24);
        c.textAlign = 'center'; c.font = '800 54px Inter'; c.fillStyle = '#ff8aa0'; c.fillText('YOUR FILES ARE ENCRYPTED', w / 2, 400);
        c.font = '500 34px Mono'; c.fillStyle = '#ffb3c1'; c.fillText('Pay to unlock… or else.', w / 2, 470);
      }
    });
    big.draw((c, w, h) => {
      const s = ['3', '2', '1']; c.textAlign = 'center';
      s.forEach((d, i) => { const p = easeBack(range(lt, 2.2 + i * .8, 2.8 + i * .8)) * (1 - easeIn(range(lt, 6.2, 6.8))); c.globalAlpha = clamp(p); c.font = '900 200px Inter'; c.fillStyle = i === 2 ? CSS.violet : CSS.cyan; c.shadowColor = c.fillStyle; c.shadowBlur = 28; c.fillText(d, 150 + i * 300, 210); });
      c.globalAlpha = clamp(easeOut(range(lt, 4.4, 5)) * (1 - easeIn(range(lt, 6.2, 6.8)))); c.shadowBlur = 0; c.fillStyle = '#8fb3cc'; c.font = '800 70px Inter'; c.fillText('·', 300, 170); c.fillText('·', 600, 170); c.globalAlpha = 1;
    });
    bigM.lookAt(camera.position);
    const a = lerp(.12, -.08, easeIO(range(lt, 0, 14)));
    cam(Math.sin(a) * 13 + .6, 2.2, Math.cos(a) * 13, .7, .3, 0);
  };
});

// ═════════════════════════════════════════════ SCENE 8 · ENCRYPTION (122–136)
defineScene('encrypt', 122, 136, (G, T0) => {
  G.position.x = 1.6; G.scale.setScalar(.86);
  const T = x => T0 + x;
  const A = new THREE.Vector3(-4.3, -.4, 0), B = new THREE.Vector3(4.3, -.4, 0);
  const curve = new THREE.CatmullRomCurve3([A.clone().add(new THREE.Vector3(.9, 0, 0)), new THREE.Vector3(-1.5, .25, 0), new THREE.Vector3(1.5, .25, 0), B.clone().add(new THREE.Vector3(-1.1, 0, 0))]);
  const tube = new THREE.Mesh(new THREE.TubeGeometry(curve, 160, .55, 32), fresnelMat(COL.cyan, { power: 1.6, intensity: 1.0, base: .02 })); G.add(tube);
  const rings = []; for (let i = 0; i <= 14; i++) { const u = i / 14; const r = new THREE.Mesh(new THREE.TorusGeometry(.58, .025, 8, 64), basicGlow(COL.cyan, 3)); r.position.copy(curve.getPointAt(u)); r.lookAt(r.position.clone().add(curve.getTangentAt(u))); G.add(r); rings.push(r); }
  // phone
  const phone = new THREE.Group(); phone.position.copy(A); G.add(phone);
  phone.add(new THREE.Mesh(new RoundedBoxGeometry(1.3, 2.6, .12, 6, .16), metalMat));
  const psc = canvasTex(360, 720, (c, w, h) => { const g = c.createLinearGradient(0, 0, 0, h); g.addColorStop(0, '#0b1a3a'); g.addColorStop(1, '#140a33'); c.fillStyle = g; c.beginPath(); c.roundRect(0, 0, w, h, 40); c.fill(); icon(c, 'user', w / 2, 260, 70, CSS.cyan, 8, 18); c.font = '700 36px Inter'; c.fillStyle = '#e8f3ff'; c.textAlign = 'center'; c.fillText('You', w / 2, 420); });
  const pm = texPlane(psc, 1.18, { intensity: 1.3 }); pm.position.z = .065; phone.add(pm);
  // bank tower
  const bank = new THREE.Group(); bank.position.copy(B); G.add(bank);
  bank.add(new THREE.Mesh(new RoundedBoxGeometry(1.6, 3.0, 1.2, 3, .08), darkMetal));
  const bsc = canvasTex(320, 600, (c, w, h) => { for (let y = 0; y < 9; y++) for (let x = 0; x < 4; x++) { c.fillStyle = hash(x, y) > .3 ? hexA(CSS.cyan, .5 + .5 * hash(y, x)) : 'rgba(80,120,160,.15)'; c.fillRect(30 + x * 70, 150 + y * 48, 46, 26); } icon(c, 'bank', w / 2, 70, 52, CSS.amber, 8, 16); });
  const bm = texPlane(bsc, 1.5, { intensity: 1.4 }); bm.position.z = .61; bank.add(bm);
  // messages
  const msgs = ['PIN: 4821', 'Card: 4929 1234…', 'Password: sunflower7'];
  const mc = msgs.map(() => canvasTex(720, 150)); const mm = mc.map(c => { const m = texPlane(c, 2.6, { intensity: 1.6 }); G.add(m); return m; });
  const GL = '#%&@$!?*+=/<>{}[]ΣΞΨΩλ§¶01';
  const scr = (str, p, seed, tt) => [...str].map((ch, k) => (ch !== ' ' && hash(k, seed) < p) ? GL[Math.floor(hash(k + seed, Math.floor(tt * 20)) * GL.length)] : ch).join('');
  // eavesdropper
  const eve = new THREE.Group(); eve.position.set(.1, 3.05, .6); G.add(eve);
  const wifi = makeTile('wifi', CSS.amber, 1.0); wifi.position.x = -1.0; eve.add(wifi);
  const eyeT = makeTile('eye', CSS.red, 1.0); eyeT.position.x = .3; eve.add(eyeT);
  const seeC = canvasTex(820, 140); const seeM = texPlane(seeC, 3.1, { intensity: 1.5 }); seeM.position.set(-.2, -1.05, 0); eve.add(seeM);
  const sniff = new Pts(60); G.add(sniff.obj);
  // https bar
  const bar = canvasTex(1100, 150, (c, w, h) => { c.fillStyle = 'rgba(6,14,30,.85)'; c.strokeStyle = hexA(CSS.green, .9); c.lineWidth = 4; c.beginPath(); c.roundRect(4, 4, w - 8, h - 8, 70); c.fill(); c.stroke(); icon(c, 'lock', 85, 76, 32, CSS.green, 9, 14); c.font = '600 54px Mono'; c.fillStyle = '#bff7e3'; c.fillText('https://', 140, 94); c.fillStyle = '#e8f3ff'; c.fillText('mybank.example', 400, 94); });
  const barM = texPlane(bar, 4.4, { intensity: 1.3 }); barM.position.set(0, -2.45, 1.2); G.add(barM);

  habit(T(.4), T(13.6), 6, 'Encrypt &amp; connect safely', 'Look for <strong>https://</strong> and the padlock. Avoid banking on <strong>public Wi-Fi</strong> — or use a trusted VPN. Turn on <strong>device encryption</strong>.');
  tag(T(2.6), T(5.0), 'red', 'Unprotected — anyone can read it', () => curve.getPointAt(.5).add(new THREE.Vector3(0, -.6, 0)), { len: 60, side: 'down' });
  tag(T(6.4), T(9.0), 'green', 'Encrypted tunnel', () => curve.getPointAt(.25).add(new THREE.Vector3(0, -.6, 0)), { len: 60, side: 'down' });

  return (lt) => {
    viewShift = .14; gridOn = 1;
    const secure = easeIO(range(lt, 5.4, 6.4));
    redAmt = .25 * env(lt, 2.4, 5.6, .5, .6);
    phone.scale.setScalar(Math.max(.001, easeBack(range(lt, .3, 1.1)))); bank.scale.setScalar(Math.max(.001, easeBack(range(lt, .5, 1.3))));
    phone.rotation.y = .35 + Math.sin(lt * .8) * .08; bank.rotation.y = -.35;
    const ts = easeOut(range(lt, .8, 1.8));
    tube.scale.set(1, Math.max(.001, ts), Math.max(.001, ts));
    tube.material.uniforms.uColor.value.set(lt < 5.4 ? 0x5b6b82 : COL.cyan).lerp(new THREE.Color(COL.cyan), secure);
    tube.material.uniforms.uInt.value = lerp(.5, 1.1, secure) + pulse(lt, 6.0, .6) * 1.5;
    rings.forEach((r, i) => { const on = easeOut(range(lt, 5.4 + i * .06, 5.7 + i * .06)); r.scale.setScalar(Math.max(.001, ts * (.3 + .7 * on))); r.material.color.copy(glow(on > .5 ? COL.cyan : 0x334155, on > .5 ? 2.6 + pulse(lt, 5.6 + i * .06, .3) * 4 : 1)); });
    // messages
    const starts = [1.6, 6.5, 9.4];
    let midText = '';
    msgs.forEach((m, i) => {
      const u = range(lt, starts[i], starts[i] + 3.6);
      const on = u > 0 && u < 1; mm[i].visible = on;
      const p = curve.getPointAt(clamp(u)); mm[i].position.copy(p).add(new THREE.Vector3(0, 0, .0)); mm[i].lookAt(camera.position);
      mm[i].scale.setScalar(Math.max(.001, easeBack(range(u, 0, .08)) * (1 - easeIn(range(u, .93, 1)))));
      const enc = i === 0 ? 0 : range(u, .08, .25) * (1 - range(u, .8, .95));
      const txt = scr(m, enc, i * 13 + 1, lt);
      if (u > .3 && u < .7) midText = txt;
      mc[i].draw((c, w, h) => {
        const col = i === 0 ? CSS.red : enc > .5 ? CSS.green : CSS.cyan;
        c.fillStyle = 'rgba(6,14,30,.85)'; c.strokeStyle = col; c.lineWidth = 4; c.shadowColor = col; c.shadowBlur = 14; c.beginPath(); c.roundRect(6, 6, w - 12, h - 12, 30); c.fill(); c.stroke(); c.shadowBlur = 0;
        icon(c, enc > .5 ? 'lock' : 'chat', 70, h / 2, 30, col, 8, 10);
        c.font = '700 48px Mono'; c.fillStyle = '#fff'; c.textAlign = 'left'; c.fillText(txt, 120, h / 2 + 16);
      });
    });
    // eavesdropper
    eve.scale.setScalar(Math.max(.001, easeBack(range(lt, 2.0, 2.8))));
    wifi.lookAt(camera.position); eyeT.lookAt(camera.position);
    const sees = midText || '…';
    seeC.draw((c, w, h) => {
      const exposed = lt < 5.6;
      const col = exposed ? CSS.red : CSS.green;
      c.fillStyle = 'rgba(6,14,30,.8)'; c.beginPath(); c.roundRect(4, 4, w - 8, h - 8, 26); c.fill();
      c.font = '600 28px Inter'; c.fillStyle = CSS.dim; c.textAlign = 'left'; c.fillText('Snooper sees:', 30, 82);
      c.font = '700 44px Mono'; c.fillStyle = col; c.shadowColor = col; c.shadowBlur = 12; c.fillText(sees, 250, 88);
    });
    for (let i = 0; i < 60; i++) { const u = ((lt * .8 + i / 60) % 1); const from = curve.getPointAt(.5); const to = eve.position.clone().add(new THREE.Vector3(.3, -.2, 0)); const p = from.clone().lerp(to, u); sniff.set(i, p.x + Math.sin(i) * .1, p.y, p.z, .07, (midText ? .8 : .15) * Math.sin(u * Math.PI) * eve.scale.x, glow(lt < 5.6 ? COL.red : COL.amber, 2)); }
    sniff.commit();
    barM.scale.setScalar(Math.max(.001, easeBack(range(lt, 9.0, 9.8)))); barM.lookAt(camera.position.clone().setY(barM.position.y + 1));
    const a = lerp(.12, -.06, easeIO(range(lt, 0, 14)));
    cam(Math.sin(a) * 13 + .8, 1.6, Math.cos(a) * 13, .8, .35, 0);
  };
});

// ═════════════════════════════════════════════ SCENE 9 · RECAP & OUTRO (136–152)
defineScene('outro', 136, 152, (G, T0) => {
  const T = x => T0 + x;
  const globe = createGlobe(2000, 2.0); G.add(globe.group);
  const shell = new THREE.Mesh(new THREE.IcosahedronGeometry(3.1, 3), fresnelMat(COL.cyan, { power: 2.4, intensity: 1.4, base: .03 })); G.add(shell);
  const shellW = new THREE.Mesh(new THREE.IcosahedronGeometry(3.12, 3), new THREE.ShaderMaterial({
    uniforms: { uColor: { value: glow(COL.cyan, 1.6) }, uClipY: { value: -10 }, uOpacity: { value: .5 } },
    vertexShader: `varying vec3 vL; void main(){ vL=position; gl_Position = projectionMatrix*modelViewMatrix*vec4(position,1.); }`,
    fragmentShader: `uniform vec3 uColor; uniform float uClipY, uOpacity; varying vec3 vL; void main(){ if(vL.y>uClipY) discard; float e = smoothstep(uClipY-.3,uClipY,vL.y)*3.; gl_FragColor=vec4(uColor*(uOpacity+e), uOpacity+e); }`,
    wireframe: true, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false,
  })); G.add(shellW);
  const items = [['key', CSS.cyan], ['phone', CSS.violet], ['mailwarn', CSS.red], ['refresh', CSS.green], ['cloudup', CSS.blue], ['lock', CSS.amber]];
  const tiles = items.map(([n, c]) => { const t = makeTile(n, c, 1.05); G.add(t); return t; });
  const burst = new Pts(300); G.add(burst.obj);

  const svg = `<svg viewBox="0 0 30 30"><path d="M6 15.5l6 6L24 9" fill="none" stroke="#34d399" stroke-width="4" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="60" stroke-dashoffset="60" style="filter:drop-shadow(0 0 6px #34d399)"/></svg>`;
  const rows = ['Strong, unique passwords', 'Two-factor authentication', 'Think before you click', 'Keep software updated', 'Back up: 3-2-1', 'Encrypt &amp; connect safely'];
  caption(T(.6), T(8.6), 'check', `<div class="k" style="font-family:Mono;font-weight:700;font-size:22px;letter-spacing:.24em;color:#67e8f9;margin-bottom:26px">YOUR 6 HABITS</div>` + rows.map((r, i) => `<div class="row" data-d="${(1.4 + i * .55).toFixed(2)}"><span class="box">${svg}</span>${r}</div>`).join(''), { wordDelay: 0 });
  caption(T(9.6), T(15.4), 'hero', `<div class="t" style="font-size:96px;letter-spacing:.01em">Your data is worth protecting.</div><div class="s" data-d="1.0">Small habits. Big protection. <b>Stay safe online.</b></div>`, { wordDelay: .09 });

  return (lt) => {
    gridOn = 1; redAmt = 0;
    viewShift = lerp(.14, 0, easeIO(range(lt, 8.4, 9.8)));
    globe.update(range(lt, 0, 2.4), lt + 20, range(lt, 1, 3));
    const lift = easeIO(range(lt, 8.6, 10.2));
    const gy = lerp(0, 1.3, lift);
    globe.group.position.y = gy; shell.position.y = gy; shellW.position.y = gy;
    const clipY = lerp(-3.4, 3.4, easeIO(range(lt, 1.0, 4.4)));
    shellW.material.uniforms.uClipY.value = clipY; shell.material.uniforms.uClipY.value = clipY;
    shell.material.uniforms.uInt.value = 1.2 + pulse(lt, 9.2, .6) * 3;
    shell.rotation.y = shellW.rotation.y = lt * .1;
    tiles.forEach((t, i) => {
      const a = lt * .35 + i / 6 * Math.PI * 2;
      const rr = lerp(4.6, 3.1, easeIn(range(lt, 8.4, 9.2)));
      t.position.set(Math.cos(a) * rr, gy + Math.sin(a * 2 + i) * .35, Math.sin(a) * rr);
      const s = easeBack(range(lt, 1.6 + i * .55, 2.3 + i * .55)) * (1 - easeIn(range(lt, 8.8, 9.25)));
      t.scale.setScalar(Math.max(.001, s)); t.lookAt(camera.position);
    });
    for (let i = 0; i < 300; i++) {
      const life = clamp((lt - 9.2) / 2.0);
      const d = new THREE.Vector3(hash(i, 1) - .5, hash(i, 2) - .5, hash(i, 3) - .5).normalize();
      const p = d.multiplyScalar(3.2 + easeOut(life) * (3 + hash(i, 4) * 5));
      burst.set(i, p.x, p.y + gy, p.z, .08, lt > 9.2 ? (1 - life) : 0, glow(i % 3 ? COL.cyan : COL.white, 2.4));
    }
    burst.commit();
    const a = lt * .06 + .2;
    const d = lerp(13, 17, easeIO(range(lt, 8, 11)));
    cam(Math.sin(a) * d, lerp(2.2, 1.0, easeIO(range(lt, 8, 11))), Math.cos(a) * d, 0, lerp(0, .5, easeIO(range(lt, 8, 11))), 0);
  };
});

// ───────────────────────────────────────────── frame driver
const dip = document.getElementById('dip');
const cuts = scenes.slice(1).map(s => s.start);
function renderAt(t) {
  t = clamp(t, 0, DURATION - 1e-4);
  let active = null;
  for (const s of scenes) { const on = t >= s.start && t < s.end; s.group.visible = on; if (on) active = s; }
  if (active) active.update(t - active.start, t);
  // view offset (shifts 3D content right while a habit card sits on the left)
  if (viewShift > 0.001) camera.setViewOffset(W, H, -viewShift * W, 0, W, H); else camera.clearViewOffset();
  camera.updateProjectionMatrix();
  bgMat.uniforms.uRed.value = redAmt;
  gridMat.uniforms.uColor.value.set(COL.cyan).lerp(new THREE.Color(COL.red), redAmt);
  gridMat.uniforms.uOpacity.value = .45 * gridOn;
  gridMat.uniforms.uCam.value.copy(camera.position);
  rimC.color.set(COL.cyan).lerp(new THREE.Color(COL.red), redAmt);
  updateDust(t, redAmt);
  scene.updateMatrixWorld(true);
  // transitions: quick dip at each cut + fade in/out
  let d = 0; for (const c of cuts) d = Math.max(d, 1 - Math.abs(t - c) / .42);
  d = Math.max(d, 1 - range(t, 0, 1.2), range(t, DURATION - 1.4, DURATION - .2));
  dip.style.opacity = easeIO(clamp(d));
  bloom.strength = .85 + .35 * redAmt;
  composer.render();
  updateCaptions(t); updateTags(t); updateHud(t);
}

async function boot() {
  await Promise.all(['300', '400', '500', '600', '700', '800', '900'].map(w => document.fonts.load(`${w} 40px Inter`)).concat([document.fonts.load('500 40px Mono'), document.fonts.load('700 40px Mono')]));
  await document.fonts.ready;
  window.DURATION = DURATION;
  window.renderAt = renderAt;
  const q = new URLSearchParams(location.search);
  if (q.has('t')) renderAt(parseFloat(q.get('t')));
  else if (q.has('play')) { const s = performance.now(); const loop = () => { renderAt(((performance.now() - s) / 1000) % DURATION); requestAnimationFrame(loop); }; loop(); }
  else renderAt(0);
  window.READY = true;
}
boot();
