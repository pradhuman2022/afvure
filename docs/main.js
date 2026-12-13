// The page's motion: scroll reveals, a count-up, and the hero's 3D chain (three.js, served from ./vendor, nothing from other sites).
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;

// nav border once the page moves
const nav = document.querySelector('.nav');
addEventListener('scroll', () => nav.classList.toggle('scrolled', scrollY > 8), { passive: true });

// reveal on scroll: each element gets .in once, when it first comes into view
const seen = new IntersectionObserver(entries => {
  for (const e of entries) if (e.isIntersecting) { e.target.classList.add('in'); seen.unobserve(e.target); }
}, { threshold: 0.18 });
document.querySelectorAll('.reveal, .card, .chain, .findings').forEach(el => seen.observe(el));

// "found 2,000 vulnerabilities": counts up when the heading comes into view
const count = document.getElementById('count');
const total = Number(count.dataset.from);
new IntersectionObserver(([e], o) => {
  if (!e.isIntersecting) return;
  o.disconnect();
  if (still) return;
  const t0 = performance.now(), ms = 1600;
  const step = now => {
    const k = Math.min(1, (now - t0) / ms), eased = 1 - (1 - k) ** 3;
    count.textContent = Math.round(total * eased).toLocaleString('en-US');
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}, { threshold: 0.6 }).observe(count);

// ---- hero: a chain of links, proven one link at a time ----
const canvas = document.getElementById('scene');
const pills = [...document.querySelectorAll('#phase li')];
const CYCLE = 10;  // seconds: investigate 0.5-4, quote check 4-5, verify 5-7.5, sure 7.5-9.6, fade out
const phaseOf = t => (t < 4 ? 0 : t < 5 ? 1 : t < 7.5 ? 2 : 3);
const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
const smooth = x => { x = clamp(x); return x * x * (3 - 2 * x); };

function showPhase(p) {
  pills.forEach((li, i) => { li.classList.toggle('on', i === p); li.classList.toggle('done', i < p); });
}

async function hero() {
  const THREE = await import('three');
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'high-performance' });
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(32, 1, 0.1, 100);
  camera.position.set(0, 0, 16);

  scene.add(new THREE.HemisphereLight(0xe9ece4, 0x090a09, 0.9));
  const key = new THREE.DirectionalLight(0xffffff, 2.2); key.position.set(-5, 6, 8); scene.add(key);
  const glow = new THREE.PointLight(0xc8f04a, 0, 18, 1.6); scene.add(glow);

  // one link: a stadium (two half circles joined by straight sides), drawn as a tube
  const R = 0.62, L = 1.25, TUBE = 0.15;
  const pts = [];
  for (let i = 0; i < 96; i++) {
    const s = (i / 96) * (2 * L + 2 * Math.PI * R), half = L + Math.PI * R;
    const side = s < half ? 1 : -1, u = s < half ? s : s - half;
    if (u < L) pts.push(new THREE.Vector3(side * (u - L / 2), side * R, 0));
    else { const a = (u - L) / R; pts.push(new THREE.Vector3(side * (L / 2 + R * Math.sin(a)), side * R * Math.cos(a), 0)); }
  }
  const geo = new THREE.TubeGeometry(new THREE.CatmullRomCurve3(pts, true, 'centripetal'), 200, TUBE, 18, true);

  const N = 5, STEP = L + 2 * R - 0.55;
  const chain = new THREE.Group();
  const grey = new THREE.Color(0x4a4e48), lime = new THREE.Color(0xc8f04a), white = new THREE.Color(0xf4f5f1);
  const links = [];
  for (let i = 0; i < N; i++) {
    const m = new THREE.MeshStandardMaterial({ color: grey.clone(), metalness: 0.35, roughness: 0.3, emissive: lime.clone(), emissiveIntensity: 0 });
    const mesh = new THREE.Mesh(geo, m);
    mesh.position.x = (i - (N - 1) / 2) * STEP;
    mesh.rotation.x = i % 2 ? Math.PI / 2 : 0;  // every other link turned, so they hook through each other
    chain.add(mesh); links.push(mesh);
  }
  // the end of the chain: what an attacker would get
  const prize = new THREE.Mesh(new THREE.IcosahedronGeometry(0.42, 1), new THREE.MeshStandardMaterial({ color: 0x1a1d19, emissive: 0xc8f04a, emissiveIntensity: 0, flatShading: true, roughness: 0.4 }));
  prize.position.x = ((N - 1) / 2) * STEP + STEP * 0.95;
  chain.add(prize);
  // the verifier: a thin ring that slides along the chain
  const ring = new THREE.Mesh(new THREE.TorusGeometry(1.15, 0.025, 8, 80), new THREE.MeshBasicMaterial({ color: 0xf4f5f1, transparent: true, opacity: 0 }));
  ring.rotation.y = Math.PI / 2;
  chain.add(ring);
  chain.rotation.z = 0.42;
  chain.scale.setScalar(0.62);
  scene.add(chain);

  // the dot field behind it, denser toward the middle like a cloud
  const DOTS = 2600, pos = new Float32Array(DOTS * 3), col = new Float32Array(DOTS * 3);
  let seed = 7; const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);  // fixed seed: the same cloud every visit
  for (let i = 0; i < DOTS; i++) {
    const r = 3 + rnd() ** 0.7 * 11, th = rnd() * Math.PI * 2, ph = Math.acos(2 * rnd() - 1);
    pos.set([r * Math.sin(ph) * Math.cos(th) * 1.5, r * Math.sin(ph) * Math.sin(th) * 0.8, r * Math.cos(ph) * 0.6 - 5], i * 3);
    const c = rnd() < 0.05 ? [0.78, 0.94, 0.29] : [0.2, 0.22, 0.2].map(v => v + rnd() * 0.12);
    col.set(c, i * 3);
  }
  const dots = new THREE.Points(new THREE.BufferGeometry().setAttribute('position', new THREE.BufferAttribute(pos, 3)).setAttribute('color', new THREE.BufferAttribute(col, 3)),
    new THREE.PointsMaterial({ size: 0.05, vertexColors: true, transparent: true, opacity: 0.85, sizeAttenuation: true }));
  scene.add(dots);

  const mouse = { x: 0, y: 0, tx: 0, ty: 0 };
  addEventListener('pointermove', e => { mouse.tx = e.clientX / innerWidth - 0.5; mouse.ty = e.clientY / innerHeight - 0.5; }, { passive: true });

  let held = null;  // the moment drawn when the scene does not move: redrawn after every resize, which clears the canvas
  function resize() {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    const a = w / h, twoCol = innerWidth > 960;  // same breakpoint as style.css
    if (twoCol) {  // chain sits in the right half beside the text; step back on tall windows so it still fits there
      camera.position.z = 16 * Math.max(1, 1.8 / a);
      scene.position.set(0.35 * Math.tan(THREE.MathUtils.degToRad(16)) * camera.position.z * a, -0.3, 0);
    } else {  // stacked hero: chain centred under the text
      camera.position.z = a < 1 ? 22 : 12;
      scene.position.set(0, 0, 0);
    }
    camera.updateProjectionMatrix();
    if (held !== null) frame(held);
  }
  addEventListener('resize', resize); resize();

  // everything below is a function of the cycle time t, so a frame can be drawn for any moment
  let shown = -1;
  function frame(time) {
    const t = time % CYCLE, fade = 1 - smooth((t - 9.6) / 0.4);
    const front = ((t - 0.5) / 3.5) * N;                 // investigator: lights links in order
    const check = clamp((t - 4) / 1) * N;               // quote check: a quick white flash per link
    const verify = ((t - 5) / 2.5) * (N + 1);           // verifier: the ring passes each link
    links.forEach((m, i) => {
      const found = smooth(front - i), flash = Math.max(0, 1 - Math.abs(check - i - 0.5) * 2.2) * (t > 4 && t < 5.2 ? 1 : 0);
      const ok = smooth(verify - i - 0.5), sure = t > 7.5 ? 0.25 + 0.15 * Math.sin((t - 7.5) * 4) : 0;
      m.material.color.copy(grey).lerp(lime, ok * 0.85 * fade).lerp(white, flash * 0.6);
      m.material.emissiveIntensity = (found * 0.05 + ok * 0.3 + sure) * fade + flash * 0.5;
      m.rotation.y = Math.sin(time * 0.8 + i * 0.6) * 0.06;
    });
    ring.position.x = (verify - 0.5 - (N - 1) / 2) * STEP;
    ring.material.opacity = t > 5 && t < 7.6 ? 0.85 : 0;
    prize.material.emissiveIntensity = smooth((t - 7.3) / 0.6) * (0.9 + 0.3 * Math.sin(t * 5)) * fade;
    prize.rotation.set(time * 0.4, time * 0.6, 0);
    glow.intensity = (t > 7.5 ? 28 : lit(front) * 6) * fade;
    glow.position.set(Math.cos(0.42) * ring.position.x * 0.62, Math.sin(0.42) * ring.position.x * 0.62, 3);

    mouse.x += (mouse.tx - mouse.x) * 0.05; mouse.y += (mouse.ty - mouse.y) * 0.05;
    chain.rotation.y = Math.sin(time * 0.25) * 0.25 + mouse.x * 0.4;
    chain.rotation.x = mouse.y * 0.25;
    dots.rotation.y = time * 0.02 + mouse.x * 0.15;
    dots.rotation.x = mouse.y * 0.08;
    renderer.render(scene, camera);

    const p = phaseOf(t);
    if (p !== shown) { shown = p; showPhase(p); }
  }
  const lit = f => clamp(f / N);  // share of the chain the investigator has reached

  const at = new URLSearchParams(location.search).get('t');  // ?t=6 draws that one moment, for checking a frame
  if (still || at) { held = at ? Number(at) : 8.4; frame(held); return; }  // reduced motion: one still frame, the chain proven
  let visible = true, t0 = performance.now();
  new IntersectionObserver(([e]) => { visible = e.isIntersecting; }).observe(canvas);
  (function loop(now) {
    if (visible && !document.hidden) frame((now - t0) / 1000);
    requestAnimationFrame(loop);
  })(t0);
}

hero().catch(() => {  // no WebGL, or three.js did not load: show the logo instead
  canvas.hidden = true;
  document.querySelector('.hero-fallback').hidden = false;
  showPhase(3);
});
