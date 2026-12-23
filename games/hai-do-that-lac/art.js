// Hình vẽ bằng canvas. Mọi hàm vẽ quanh gốc (0,0), một ô dài 1 đơn vị.
const Art = (() => {
  'use strict';
  const TAU = Math.PI * 2;
  const hash = (x, y) => { const n = Math.sin(x * 127.1 + y * 311.7) * 43758.5453; return n - Math.floor(n); };
  function shape(c, fill, pts, stroke) {
    c.beginPath(); c.moveTo(pts[0], pts[1]);
    for (let i = 2; i < pts.length; i += 2) c.lineTo(pts[i], pts[i + 1]);
    c.closePath(); c.fillStyle = fill; c.fill();
    if (stroke) { c.strokeStyle = stroke; c.lineWidth = 0.03; c.stroke(); }
  }
  function disc(c, fill, x, y, r, ry) { c.beginPath(); c.ellipse(x, y, r, ry || r, 0, 0, TAU); c.fillStyle = fill; c.fill(); }
  function line(c, color, w, pts) {
    c.beginPath(); c.moveTo(pts[0], pts[1]);
    for (let i = 2; i < pts.length; i += 2) c.lineTo(pts[i], pts[i + 1]);
    c.strokeStyle = color; c.lineWidth = w; c.lineCap = c.lineJoin = 'round'; c.stroke();
  }
  function hull(c, w, h, y, fill, trim) {
    c.beginPath(); c.moveTo(-w, y); c.lineTo(w + 0.06, y - 0.03);
    c.quadraticCurveTo(w * 0.8, y + h, w * 0.45, y + h); c.lineTo(-w * 0.6, y + h); c.quadraticCurveTo(-w, y + h, -w, y);
    c.closePath(); c.fillStyle = fill; c.fill();
    line(c, trim, 0.045, [-w + 0.02, y + 0.03, w, y + 0.01]);
  }
  const wake = c => { c.globalAlpha *= 0.45; disc(c, '#0d5963', 0, 0.3, 0.4, 0.09); c.globalAlpha /= 0.45; };

  const UNITS = {
    scout(c) {
      wake(c); line(c, '#5b3524', 0.04, [0, 0.15, 0, -0.4]);
      shape(c, '#ffe08a', [0.03, -0.4, 0.34, 0.08, 0.03, 0.08]); shape(c, '#f2b84b', [-0.03, -0.3, -0.03, 0.08, -0.24, 0.08]);
      hull(c, 0.3, 0.17, 0.13, '#8a4b2c', '#ffe08a'); shape(c, '#ff6b57', [0, -0.4, -0.15, -0.36, 0, -0.32]);
    },
    war(c) {
      wake(c); line(c, '#4b2c22', 0.05, [-0.15, 0.12, -0.15, -0.36]); line(c, '#4b2c22', 0.05, [0.14, 0.12, 0.14, -0.42]);
      for (const [x, y, w, h] of [[-0.31, -0.32, 0.29, 0.34], [0.0, -0.38, 0.31, 0.4]]) {
        c.fillStyle = '#f7f3e6'; c.fillRect(x, y, w, h); c.fillStyle = '#ff6b57'; c.fillRect(x, y + h * 0.38, w, h * 0.24);
      }
      hull(c, 0.41, 0.23, 0.1, '#6e3323', '#f2b84b');
      for (const x of [-0.2, 0, 0.2]) disc(c, '#1b2145', x, 0.21, 0.035);
    },
    salvager(c) {
      wake(c); hull(c, 0.38, 0.25, 0.08, '#3f6b3a', '#d8e59a');
      c.fillStyle = '#f7f3e6'; c.fillRect(-0.3, -0.12, 0.24, 0.2); c.fillStyle = '#1b2145'; c.fillRect(-0.24, -0.06, 0.12, 0.08);
      line(c, '#f2b84b', 0.055, [0.02, 0.08, 0.27, -0.36]); line(c, '#f2b84b', 0.04, [0.12, 0.08, 0.12, -0.1]);
      line(c, '#f7f3e6', 0.022, [0.27, -0.36, 0.27, -0.1]);
      c.beginPath(); c.arc(0.25, -0.07, 0.05, -0.4, Math.PI * 0.9); c.strokeStyle = '#f7f3e6'; c.lineWidth = 0.035; c.stroke();
    },
    pirate(c) {
      wake(c); line(c, '#2a1a22', 0.045, [0, 0.12, 0, -0.4]);
      shape(c, '#26203a', [-0.26, -0.33, 0.28, -0.36, 0.22, 0.05, -0.2, 0.05]);
      line(c, '#f7f3e6', 0.045, [-0.08, -0.24, 0.1, -0.06]); line(c, '#f7f3e6', 0.045, [0.1, -0.24, -0.08, -0.06]);
      hull(c, 0.33, 0.2, 0.11, '#3a2230', '#ff6b57');
    },
    gunboat(c) {
      wake(c); hull(c, 0.42, 0.2, 0.12, '#46415c', '#ff6b57');
      disc(c, '#6a6486', -0.05, 0.05, 0.17, 0.15); line(c, '#26203a', 0.1, [0.02, 0, 0.36, -0.13]); disc(c, '#ff6b57', -0.08, 0.02, 0.045);
      line(c, '#26203a', 0.035, [-0.28, 0.1, -0.28, -0.3]); shape(c, '#ff6b57', [-0.28, -0.3, -0.08, -0.24, -0.28, -0.17]);
    },
    serpent(c, t) {
      const b = Math.sin(t * 2.4) * 0.03;
      for (const [x, r] of [[-0.3, 0.1], [-0.08, 0.14]]) {
        c.beginPath(); c.arc(x, 0.22 + b, r, Math.PI, 0); c.strokeStyle = '#7b3fa0'; c.lineWidth = 0.12; c.lineCap = 'butt'; c.stroke();
      }
      c.beginPath(); c.moveTo(0.16, 0.24); c.quadraticCurveTo(0.08, -0.12 + b, 0.2, -0.24 + b); c.strokeStyle = '#7b3fa0'; c.lineWidth = 0.14; c.lineCap = 'round'; c.stroke();
      shape(c, '#c77be0', [0.06, -0.2 + b, 0.0, -0.36 + b, 0.18, -0.3 + b]);
      disc(c, '#7b3fa0', 0.25, -0.26 + b, 0.13, 0.1); disc(c, '#ffe08a', 0.28, -0.29 + b, 0.035);
      line(c, '#ff6b57', 0.025, [0.37, -0.24 + b, 0.45, -0.21 + b]);
    },
    kraken(c, t) {
      for (let i = 0; i < 6; i++) {
        const s = i < 3 ? -1 : 1, k = i % 3, w = Math.sin(t * 1.8 + i) * 0.07;
        c.beginPath(); c.moveTo(s * 0.12, 0.15);
        c.bezierCurveTo(s * (0.35 + k * 0.06), 0.4 - k * 0.1, s * (0.5 + k * 0.04), 0.3 - k * 0.25 + w, s * (0.38 + k * 0.09), -0.02 - k * 0.2 + w);
        c.strokeStyle = k % 2 ? '#8c2f55' : '#a63a63'; c.lineWidth = 0.09; c.lineCap = 'round'; c.stroke();
      }
      disc(c, '#a63a63', 0, -0.14, 0.27, 0.36); disc(c, '#c4557d', -0.08, -0.28, 0.09, 0.13);
      for (const s of [-1, 1]) { disc(c, '#ffe08a', s * 0.11, 0.0, 0.075, 0.085); disc(c, '#1b2145', s * 0.11, 0.01, 0.025, 0.065); }
    },
  };
  function unit(c, kind, t, face = 1) {
    c.save(); if (kind === 'kraken') c.scale(1.25, 1.25);
    c.scale(face, 1); UNITS[kind](c, t); c.restore();
  }

  const ITEMS = {
    g(c) {
      c.fillStyle = '#8a4b2c'; c.fillRect(-0.2, -0.13, 0.4, 0.3); c.strokeStyle = '#5b3524'; c.lineWidth = 0.035; c.strokeRect(-0.2, -0.13, 0.4, 0.3);
      for (const x of [-0.11, 0.01, 0.12]) disc(c, '#f2b84b', x, -0.15, 0.075, 0.06);
      disc(c, '#ffe08a', 0.05, -0.21, 0.07, 0.055);
    },
    '+'(c) {
      disc(c, '#7a4a30', 0, 0, 0.19, 0.23); line(c, '#cfd6d8', 0.035, [-0.18, -0.09, 0.18, -0.09]); line(c, '#cfd6d8', 0.035, [-0.18, 0.1, 0.18, 0.1]);
      line(c, '#7fe0a8', 0.07, [-0.08, 0, 0.08, 0]); line(c, '#7fe0a8', 0.07, [0, -0.08, 0, 0.08]);
    },
    k(c) {
      shape(c, '#f6e3b0', [-0.23, -0.17, 0.05, -0.22, 0.23, -0.14, 0.19, 0.18, -0.04, 0.14, -0.21, 0.21], '#8a5a2c');
      line(c, '#8a5a2c', 0.03, [-0.14, 0.08, -0.05, 0, 0.02, 0.04]); line(c, '#d9402b', 0.045, [0.06, -0.09, 0.15, 0.01]); line(c, '#d9402b', 0.045, [0.15, -0.09, 0.06, 0.01]);
    },
    T(c, t) {
      c.globalAlpha *= 0.55; for (let i = 0; i < 8; i++) { const a = i * TAU / 8 + t * 0.3; line(c, '#ffe08a', 0.03, [Math.cos(a) * 0.3, Math.sin(a) * 0.3, Math.cos(a) * 0.44, Math.sin(a) * 0.44]); } c.globalAlpha /= 0.55;
      c.fillStyle = '#7a3f22'; c.fillRect(-0.24, -0.02, 0.48, 0.23);
      c.beginPath(); c.moveTo(-0.24, -0.04); c.quadraticCurveTo(-0.22, -0.23, 0, -0.23); c.quadraticCurveTo(0.22, -0.23, 0.24, -0.04); c.closePath(); c.fillStyle = '#9a5630'; c.fill();
      line(c, '#f2b84b', 0.045, [-0.24, -0.02, 0.24, -0.02]); line(c, '#f2b84b', 0.035, [-0.15, -0.16, -0.15, 0.2]); line(c, '#f2b84b', 0.035, [0.15, -0.16, 0.15, 0.2]); disc(c, '#ffe08a', 0, 0.03, 0.05);
    },
  };
  const item = (c, k, t) => { c.save(); ITEMS[k](c, t || 0); c.restore(); };

  const SEA = '#1c9c9c';
  function water(c, x, y, t) {
    const h = hash(x, y);
    c.fillStyle = h > 0.5 ? '#1c9c9c' : '#1a9698'; c.fillRect(-0.5, -0.5, 1.01, 1.01);
    const ox = Math.sin(t * 0.7 + h * 9) * 0.08, wx = (h - 0.5) * 0.4, wy = (hash(y, x) - 0.5) * 0.5;
    c.beginPath(); c.moveTo(wx + ox - 0.17, wy); c.quadraticCurveTo(wx + ox - 0.085, wy - 0.09, wx + ox, wy); c.quadraticCurveTo(wx + ox + 0.085, wy + 0.09, wx + ox + 0.17, wy);
    c.strokeStyle = 'rgba(238,243,244,.28)'; c.lineWidth = 0.028; c.lineCap = 'round'; c.stroke();
  }
  // near(dx, dy) cho biết ô bên cạnh có phải đảo không, để các ô đảo liền thành một khối.
  function land(c, near, r, fill) {
    c.fillStyle = fill; c.beginPath(); c.arc(0, 0, r, 0, TAU); c.fill();
    for (const [dx, dy] of [[1, 0], [0, 1], [-1, 0], [0, -1]]) if (near(dx, dy)) c.fillRect(dx < 0 ? -0.51 : dx ? 0 : -r, dy < 0 ? -0.51 : dy ? 0 : -r, dx ? 0.51 : r * 2, dy ? 0.51 : r * 2);
    for (const dx of [-1, 1]) for (const dy of [-1, 1]) if (near(dx, 0) && near(0, dy) && near(dx, dy)) c.fillRect(dx < 0 ? -0.51 : 0, dy < 0 ? -0.51 : 0, 0.51, 0.51);
  }
  function island(c, x, y, near, layer) {
    if (layer === 0) return land(c, near, 0.5, '#5cc7b8');
    if (layer === 1) return land(c, near, 0.42, '#f3d28b');
    land(c, near, 0.29, '#4f9a57');
    const h = hash(x + 3, y + 7);
    if (h > 0.55) {
      line(c, '#7a4a30', 0.05, [0.02, 0.16, 0.06, -0.14]);
      for (const a of [-2.8, -2.1, -1.1, -0.3, 0.3]) { c.beginPath(); c.ellipse(0.06 + Math.cos(a) * 0.12, -0.15 + Math.sin(a) * 0.08, 0.14, 0.045, a, 0, TAU); c.fillStyle = '#2f7443'; c.fill(); }
    } else if (h > 0.25) { shape(c, '#8c93a8', [-0.2, 0.14, -0.03, -0.2, 0.18, 0.14]); shape(c, '#eef3f4', [-0.09, -0.08, -0.03, -0.2, 0.04, -0.08]); }
  }
  function reef(c, x, y) {
    for (let i = 0; i < 5; i++) {
      const px = (hash(x * 5 + i, y) - 0.5) * 0.66, py = (hash(x, y * 5 + i) - 0.5) * 0.6, col = i % 2 ? '#ff9d7a' : '#e8597a';
      line(c, col, 0.055, [px, py + 0.1, px, py - 0.03]); line(c, col, 0.045, [px, py + 0.03, px - 0.08, py - 0.07]); line(c, col, 0.045, [px, py + 0.03, px + 0.08, py - 0.07]);
    }
  }
  function flow(c, dx, dy, t) {
    c.save(); c.rotate(Math.atan2(dy, dx)); c.fillStyle = 'rgba(12,90,120,.5)'; c.fillRect(-0.5, -0.3, 1.01, 0.6);
    c.beginPath(); c.rect(-0.5, -0.3, 1, 0.6); c.clip();
    for (let i = -1; i < 3; i++) { const p = -0.5 + ((t * 0.5 + i / 2) % 1.5); line(c, 'rgba(238,243,244,.8)', 0.05, [p - 0.1, -0.15, p + 0.04, 0, p - 0.1, 0.15]); }
    c.restore();
  }
  function whirl(c, t) {
    disc(c, '#0f6c7c', 0, 0, 0.44);
    for (let k = 0; k < 3; k++) {
      c.beginPath();
      for (let i = 0; i <= 24; i++) { const a = k * TAU / 3 + i * 0.16 - t * 1.6, r = 0.42 - i * 0.0155; c[i ? 'lineTo' : 'moveTo'](Math.cos(a) * r, Math.sin(a) * r); }
      c.strokeStyle = 'rgba(238,243,244,.75)'; c.lineWidth = 0.04; c.lineCap = 'round'; c.stroke();
    }
    disc(c, '#0a3f55', 0, 0, 0.09);
  }
  function ink(c, t) {
    c.globalAlpha = 0.72; disc(c, '#1b1030', 0, 0, 0.4 + Math.sin(t * 5) * 0.03); for (let i = 0; i < 6; i++) disc(c, '#1b1030', Math.cos(i * 1.05) * 0.36, Math.sin(i * 1.05) * 0.36, 0.09);
    c.globalAlpha = 1; line(c, '#ff6b57', 0.07, [0, -0.2, 0, 0.05]); disc(c, '#ff6b57', 0, 0.19, 0.045);
  }
  return { unit, item, water, island, reef, flow, whirl, ink, disc, line, hash, SEA };
})();
