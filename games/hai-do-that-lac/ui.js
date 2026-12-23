// Giao diện: bến cảng, trận đấu, hoạt cảnh và âm thanh. Luật chơi nằm ở rules.js.
(() => {
  'use strict';
  const R = Rules, $ = id => document.getElementById(id);
  const KEY = 'hai-do-that-lac.v1', NODES = [[8, 72], [21, 44], [34, 66], [45, 28], [58, 60], [70, 24], [80, 54], [90, 22]];
  const CALM = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const BONUS = 20;

  let save = { gold: 0, up: {}, stars: [], mute: false, battle: null };
  let pick = 0;                 // ải đang chọn ở bến cảng
  let s = null, view = null;    // trạng thái trận, và những gì đang vẽ trên màn hình
  let sel = null, inspect = null, fixing = false, danger = false, busy = false, undo = null, cursor = null, note = '';
  let run = 0;                  // tăng mỗi khi vào/rời trận để hoạt cảnh cũ tự dừng

  // ---- Lưu ----
  function store() { try { localStorage.setItem(KEY, JSON.stringify(save)); } catch (e) { /* chơi không lưu */ } }
  function adopt(d) {
    if (!d || typeof d !== 'object') return;
    save = { gold: +d.gold || 0, up: d.up || {}, stars: Array.isArray(d.stars) ? d.stars : [], mute: !!d.mute, battle: d.battle || null };
    for (const k in R.UPGRADES) save.up[k] = Math.min(save.up[k] | 0, R.UPGRADES[k].cost.length);
  }

  // ---- Âm thanh ----
  let ac = null;
  function tone(f, to, dur, type = 'triangle', vol = 0.12, delay = 0) {
    if (save.mute) return;
    try {
      ac = ac || new AudioContext(); if (ac.state === 'suspended') ac.resume();
      const o = ac.createOscillator(), g = ac.createGain(), t = ac.currentTime + delay;
      o.type = type; o.frequency.setValueAtTime(f, t); o.frequency.exponentialRampToValueAtTime(to, t + dur);
      g.gain.setValueAtTime(vol, t); g.gain.exponentialRampToValueAtTime(0.001, t + dur);
      o.connect(g).connect(ac.destination); o.start(t); o.stop(t + dur);
    } catch (e) { /* không có âm thanh thì vẫn chơi được */ }
  }
  const sfx = {
    tap: () => tone(520, 640, 0.06, 'sine', 0.06), sail: () => tone(210, 290, 0.22, 'sine', 0.08),
    shot: () => { tone(190, 45, 0.26, 'square', 0.1); }, hurt: () => tone(120, 50, 0.2, 'sawtooth', 0.09),
    sink: () => tone(260, 40, 0.6, 'sawtooth', 0.08), warp: () => tone(180, 760, 0.35, 'sine', 0.1),
    pick: () => { tone(660, 660, 0.09); tone(990, 990, 0.16, 'triangle', 0.12, 0.09); }, heal: () => tone(420, 700, 0.22, 'sine', 0.1),
    wake: () => tone(330, 250, 0.18, 'square', 0.05), ink: () => tone(90, 60, 0.4, 'sine', 0.16),
    win: () => [523, 659, 784, 1047].forEach((f, i) => tone(f, f, 0.28, 'triangle', 0.13, i * 0.13)),
    lose: () => [330, 262, 196].forEach((f, i) => tone(f, f * 0.97, 0.36, 'triangle', 0.13, i * 0.2)),
  };

  // ---- Hộp thoại ----
  let onEsc = null;
  function dialog(title, body, acts) {
    $('dlg-title').textContent = title;
    $('dlg-body').replaceChildren(...body);
    $('dlg-acts').replaceChildren(...acts.map((a, i) => {
      const b = el('button', a.label); if (!i) { b.className = 'primary'; b.autofocus = true; }
      b.onclick = () => { $('dlg').close(); if (a.go) a.go(); };
      return b;
    }));
    onEsc = acts[acts.length - 1].go || (() => {});
    if (!$('dlg').open) $('dlg').showModal();
    $('dlg').scrollTop = 0;
  }
  $('dlg').addEventListener('cancel', e => { e.preventDefault(); $('dlg').close(); onEsc(); });
  function el(tag, text, cls) { const n = document.createElement(tag); if (text != null) n.textContent = text; if (cls) n.className = cls; return n; }
  function icon(draw) {
    const c = el('canvas'); c.width = c.height = 88; const g = c.getContext('2d');
    g.scale(88, 88); g.translate(0.5, 0.5); Art.water(g, 1, 2, 0); draw(g); return c;
  }
  function help() {
    const row = (draw, text) => { const d = el('div', null, 'key'); d.append(icon(draw), el('span', text)); return d; };
    dialog('Cách chơi', [
      el('p', 'Tìm kho báu, đưa Rùa Đá tới đó rồi trục vớt. Mỗi lượt, mỗi tàu được đi một lần rồi hành động một lần. Mất Rùa Đá là thua ải.'),
      row(g => Art.unit(g, 'scout', 0), 'Chim Én: đi xa, nhìn xa, lướt qua san hô. Bắn trong 2 ô, 1 sát thương.'),
      row(g => Art.unit(g, 'war', 0), 'Sấm Đông: bắn thẳng hàng tối đa 3 ô, 3 sát thương. Đảo chắn đạn.'),
      row(g => Art.unit(g, 'salvager', 0), 'Rùa Đá: trục vớt kho báu và sửa tàu bạn ở ô kề bên.'),
      row(g => Art.unit(g, 'pirate', 0), 'Cướp biển: 3 máu, đi 2 ô, đánh ô kề bên, 2 sát thương.'),
      row(g => Art.unit(g, 'gunboat', 0), 'Tàu pháo: 4 máu, đi 1 ô, bắn thẳng hàng 3 ô, 3 sát thương.'),
      row(g => Art.unit(g, 'serpent', 0), 'Rắn biển: 5 máu, bơi 3 ô qua cả san hô, đánh ô kề bên, 2 sát thương.'),
      row(g => Art.reef(g, 1, 1), 'San hô: tàu lớn phải dừng lại và mất 1 máu. Cướp biển và tàu pháo không vào được.'),
      row(g => Art.flow(g, 1, 0, 0), 'Dòng chảy: tàu bạn dừng ở đây sẽ trôi tới cuối dòng.'),
      row(g => Art.whirl(g, 0), 'Xoáy nước: tàu bạn dừng ở đây sẽ trồi lên ở xoáy còn lại.'),
      row(g => Art.item(g, 'k'), 'Mảnh hải đồ: nhặt đủ thì vị trí kho báu hiện ra và mới trục vớt được.'),
      row(g => Art.item(g, '+'), 'Thùng gỗ: hồi 3 máu cho tàu nhặt được.'),
      el('p', 'Địch chỉ đuổi theo khi tàu bạn tới gần hoặc khi bị bắn. Chạm vào một kẻ địch để xem tầm đánh của nó ở lượt sau.', 'tip'),
      el('p', 'Bàn phím: mũi tên và Enter trên bản đồ, 1 2 3 chọn tàu, U hoàn tác, E kết thúc lượt.', 'tip'),
    ], [{ label: 'Đã hiểu' }]);
  }

  // ---- Bến cảng ----
  const unlocked = i => i === 0 || save.stars[i - 1] > 0;
  function harbor() {
    run++; s = view = null; save.battle = null; store();
    $('harbor').hidden = false; $('battle').hidden = true;
    drawHarbor();
  }
  function drawHarbor() {
    $('purse').textContent = save.gold + ' vàng';
    $('chart').querySelectorAll('.node').forEach(n => n.remove());
    R.LEVELS.forEach((L, i) => {
      const b = el('button', String(i + 1), 'node'), st = save.stars[i] | 0;
      b.style.left = NODES[i][0] + '%'; b.style.top = NODES[i][1] + '%';
      b.dataset.state = st ? 'done' : unlocked(i) ? 'next' : 'locked';
      b.disabled = !unlocked(i);
      b.setAttribute('aria-pressed', i === pick);
      b.setAttribute('aria-label', `Ải ${i + 1}, ${L.name}, ` + (st ? st + ' sao' : unlocked(i) ? 'chưa qua' : 'chưa mở'));
      if (st) b.append(el('small', '★'.repeat(st) + '☆'.repeat(3 - st)));
      b.onclick = () => { pick = i; sfx.tap(); drawHarbor(); $('chart').querySelectorAll('.node')[i].focus(); };
      $('chart').append(b);
    });
    const L = R.LEVELS[pick];
    $('b-name').textContent = L.name; $('b-story').textContent = L.story; $('b-tip').textContent = L.tip;
    $('yard').replaceChildren(...Object.entries(R.UPGRADES).map(([k, U]) => {
      const lv = save.up[k] | 0, row = el('div', null, 'up'), name = el('div'), pips = el('span', null, 'pips'), cost = U.cost[lv];
      U.cost.forEach((_, i) => pips.append(el('i', null, i < lv ? 'on' : '')));
      name.append(el('b', U.name), pips);
      const buy = el('button', cost ? cost + ' vàng' : 'Đã đủ'); buy.id = 'buy-' + k;
      buy.disabled = !cost || save.gold < cost; buy.setAttribute('aria-label', `Nâng cấp ${U.name}, ` + buy.textContent);
      buy.onclick = () => { save.gold -= cost; save.up[k] = lv + 1; sfx.pick(); store(); drawHarbor(); $('buy-' + k).focus(); };
      row.append(name, el('span', U.desc), buy); return row;
    }));
  }
  (function chartLines() {
    let d = 'M' + NODES.map(([x, y]) => x * 5 + ' ' + y * 3).join(' L'); $('route').setAttribute('d', d);
    let h = '';
    for (const [x, y] of [[90, 210], [400, 80]]) for (let i = 0; i < 16; i++) h += `<path d="M${x} ${y}L${x + Math.cos(i * Math.PI / 8) * 700} ${y + Math.sin(i * Math.PI / 8) * 700}"/>`;
    $('rhumb').innerHTML = h;
  })();

  // ---- Vào trận ----
  function enter(level, resume) {
    run++;
    s = resume || R.start(level, save.up);
    pick = s.level;
    view = { u: {}, items: { ...s.items }, seen: s.seen.slice(), fog: s.seen.map(v => v ? 0 : 1), marks: s.marks.slice(), fx: [], gold: s.gold, keys: s.keys, turn: s.turn };
    s.units.forEach(u => { view.u[u.id] = { x: u.x, y: u.y, hp: u.hp, face: u.side === 'p' ? 1 : -1, scale: u.hp > 0 ? 1 : 0, a: 1, flash: 0 }; });
    sel = inspect = undo = null; fixing = busy = danger = false; note = ''; cursor = null;
    $('harbor').hidden = true; $('battle').hidden = false;
    $('s-name').textContent = R.LEVELS[s.level].name;
    size(); choose('salvager'); choose('scout'); keep(); paint(); requestAnimationFrame(frame);
    if (!resume) dialog(R.LEVELS[level].name, [el('p', R.LEVELS[level].story), el('p', R.LEVELS[level].tip, 'tip')],
      level === 0 && !save.stars[0] ? [{ label: 'Bắt đầu' }, { label: 'Đọc cách chơi', go: help }] : [{ label: 'Bắt đầu' }]);
    onEsc = () => {};
  }
  function keep() { save.battle = s && !s.over ? s : null; store(); }
  const ready = u => u.hp > 0 && u.side === 'p' && !u.done;
  const cur = () => sel && R.byId(s, sel);
  function choose(kind) { const u = s.units.find(o => o.kind === kind); if (u && u.hp > 0) { sel = u.id; inspect = null; fixing = false; } }
  function nextShip() {
    const n = ['scout', 'war', 'salvager'].map(k => s.units.find(u => u.kind === k)).find(useful);
    sel = n ? n.id : null; fixing = false;
  }

  // ---- Bảng điều khiển ----
  function hint() {
    if (busy) return 'Địch đang di chuyển…';
    if (note) return note;
    if (inspect) {
      const e = R.byId(s, inspect), K = R.KINDS[e.kind];
      return `${K.name}: ${e.hp}/${e.max} máu, đi ${e.move} ô, ${e.dmg} sát thương. ` + (e.awake ? 'Vùng đỏ là tầm đánh lượt sau.' : 'Nó chưa phát hiện bạn.');
    }
    const u = cur();
    if (!u) return s.units.some(useful) ? 'Chọn một tàu để ra lệnh.' : 'Cả đội đã xong. Hãy kết thúc lượt.';
    const K = R.KINDS[u.kind];
    if (u.done) return `${K.name} đã xong lượt này.`;
    if (fixing) return 'Chọn tàu cần sửa.';
    if (u.kind === 'salvager' && u.x === s.treasure.x && u.y === s.treasure.y) {
      const why = R.salvageBlock(s, u);
      if (!why) return 'Rùa Đá đang ở ngay trên kho báu. Trục vớt thôi!';
      if (why === 'keys') return `Rương còn khóa: thiếu ${s.keysTotal - s.keys} mảnh hải đồ.`;
      if (why === 'boss') return 'Hắc Trảo còn giữ rương. Phải hạ nó trước.';
    }
    const shoot = R.targets(s, u).some(o => R.visible(s, o.x, o.y));
    if (u.moved) return shoot ? `${K.name}: chạm vào địch trong vòng đỏ để bắn.` : `${K.name} đã đi. Không có địch trong tầm bắn.`;
    return `${K.name}: chạm ô sáng để đi` + (shoot ? ', hoặc bắn địch trong vòng đỏ.' : '.');
  }
  function paint() {
    if (!s) return;
    $('s-turn').innerHTML = `Lượt ${s.turn} <em>(3 sao: tối đa ${R.LEVELS[s.level].par})</em>`;
    $('s-keys').hidden = !s.keysTotal; $('s-keys').textContent = `Hải đồ ${view.keys}/${s.keysTotal}`;
    $('s-gold').textContent = view.gold + ' vàng';
    $('mute').textContent = save.mute ? 'Bật tiếng' : 'Tắt tiếng';
    $('status').textContent = hint();
    $('fleet').replaceChildren(...['scout', 'war', 'salvager'].map(k => {
      const u = s.units.find(o => o.kind === k), v = view.u[u.id], b = el('button', null, 'ship'), hp = el('div', null, 'hp' + (v.hp <= 2 ? ' low' : ''));
      for (let i = 0; i < u.max; i++) hp.append(el('i', null, i < v.hp ? 'on' : ''));
      b.append(el('b', R.KINDS[k].name), hp, el('span', v.hp <= 0 ? 'Đã chìm' : u.done ? 'Xong lượt' : u.moved ? (useful(u) ? 'Đã đi, còn hành động' : 'Đã đi') : `Đi ${u.move}, bắn ${u.range} ô`));
      b.setAttribute('aria-label', `${R.KINDS[k].name}, ${R.KINDS[k].role}, ${v.hp}/${u.max} máu`);
      b.setAttribute('aria-pressed', sel === u.id); b.disabled = v.hp <= 0;
      b.onclick = () => { if (busy) return; note = ''; choose(k); sfx.tap(); paint(); };
      return b;
    }));
    const u = cur(), can = !busy && !s.over, left = s.units.filter(useful).length;
    $('salvage').hidden = !(can && u && !R.salvageBlock(s, u));
    $('fix').hidden = !(can && u && !u.done && R.repairable(s, u).length);
    $('wait').disabled = !(can && u && !u.done);
    $('undo').disabled = !(can && undo);
    $('danger').setAttribute('aria-pressed', danger);
    $('end').disabled = !can; $('end').textContent = 'Kết thúc lượt' + (left ? ` (còn ${left} tàu)` : '');
    $('end').className = left ? '' : 'primary';
  }

  // ---- Ra lệnh ----
  async function act(ev, after) {
    if (!ev) return;
    const mine = run;
    busy = true; note = ''; inspect = null; fixing = false;
    keep();
    if (!ev.length) busy = false; else await play(ev, mine);
    if (mine !== run) return;
    busy = false; sync();
    if (s.over) return finish();
    if (after) after();
    paint();
  }
  function sync() {
    s.units.forEach(u => { const v = view.u[u.id]; v.x = u.x; v.y = u.y; v.hp = u.hp; v.a = 1; if (u.hp <= 0) v.scale = 0; else v.scale = 1; });
    Object.assign(view, { items: { ...s.items }, seen: s.seen.slice(), marks: s.marks.slice(), gold: s.gold, keys: s.keys, turn: s.turn });
  }
  // Tàu đã đi mà không có gì để bắn, sửa hay trục vớt thì coi như hết việc.
  const useful = u => ready(u) && (!u.moved || R.targets(s, u).length > 0 || R.repairable(s, u).length > 0 || !R.salvageBlock(s, u));
  function moveOn(u) { if (!useful(u) && !(u.kind === 'salvager' && R.salvageBlock(s, u) !== 'far')) nextShip(); }
  function tap(x, y) {
    if (!s || busy || s.over) return;
    note = '';
    const u = cur(), o = R.unitAt(s, x, y), foe = o && o.side === 'e' && R.visible(s, x, y) ? o : null, k = y * s.w + x;
    if (u && !u.done) {
      if (fixing && o && R.repairable(s, u).includes(o)) { undo = null; return act(R.repair(s, u.id, o.id), nextShip); }
      if (foe && R.targets(s, u).includes(foe)) { undo = null; return act(R.attack(s, u.id, foe.id), nextShip); }
      const r = R.reach(s, u);
      if (!u.moved && !o && k >= 0 && r.has(k)) {
        const back = R.clone(s), ev = R.move(s, u.id, x, y);
        undo = ev && ev.undo ? back : null;
        return act(ev, () => moveOn(u));
      }
    }
    fixing = false;
    if (o && o.side === 'p') { sel = o.id; inspect = null; }
    else if (foe) inspect = inspect === foe.id ? null : foe.id;
    else {
      inspect = null;
      if (u && !u.done && !s.seen[k]) note = 'Ô này còn sương. Phải nhìn thấy mới đi tới được.';
      else if (u && u.moved && !u.done) note = `${R.KINDS[u.kind].name} đã đi trong lượt này.`;
    }
    sfx.tap(); paint();
  }
  const orders = {
    salvage() { const u = cur(); if (u && !busy) act(R.salvage(s, u.id)); },
    fix() {
      const u = cur(); if (!u || busy) return;
      const list = R.repairable(s, u);
      if (list.length === 1) { undo = null; act(R.repair(s, u.id, list[0].id), nextShip); } else { fixing = !fixing; paint(); }
    },
    wait() { const u = cur(); if (u && !busy && !u.done) { undo = null; act(R.wait(s, u.id), nextShip); } },
    undo() { if (undo && !busy) { s = undo; undo = null; sync(); keep(); sfx.tap(); paint(); } },
    danger() { danger = !danger; paint(); },
    end() { if (busy || !s || s.over) return; undo = null; sel = null; act(R.endTurn(s), nextShip); paint(); },
    leave() {
      if (busy) return;
      dialog('Về cảng?', [el('p', 'Trận này sẽ bị bỏ và số vàng nhặt trong ải không được giữ.')], [{ label: 'Chơi tiếp' }, { label: 'Về cảng', go: harbor }]);
      onEsc = () => {};
    },
    mute() { save.mute = !save.mute; store(); paint(); },
  };
  for (const k in orders) $(k).onclick = orders[k];
  $('help-1').onclick = $('help-2').onclick = help;
  $('sail').onclick = () => { sfx.sail(); enter(pick); };

  function finish() {
    const L = s.level, mine = run;
    save.battle = null; paint();
    if (s.over === 'lose') {
      store(); sfx.lose();
      dialog('Rùa Đá đã chìm', [el('p', 'Không còn tàu nào kéo được kho báu. Hãy che cho Rùa Đá phía sau Sấm Đông, và xem tầm địch trước khi kết thúc lượt.')],
        [{ label: 'Đánh lại', go: () => enter(L) }, { label: 'Về cảng', go: harbor }]);
      return;
    }
    const st = R.stars(s), all = R.alive(s, 'p').length === 3, fast = s.turn <= R.LEVELS[L].par, got = s.gold + BONUS;
    save.stars[L] = Math.max(save.stars[L] | 0, st); save.gold += got; store(); sfx.win();
    const line = (ok, text) => el('div', (ok ? '★ ' : '☆ ') + text, 'starline' + (ok ? '' : ' off'));
    const last = L === R.LEVELS.length - 1;
    pick = last ? L : L + 1;
    dialog(last ? 'Hải đồ đã trọn vẹn' : 'Kho báu về tay', [
      ...(last ? [el('p', 'Dưới bụng Hắc Trảo là con tàu của bà ngoại, và trong khoang là nửa tấm hải đồ còn lại. Lam ghép hai nửa, thấy những vùng biển chưa ai đặt tên.')] : []),
      line(true, 'Trục vớt kho báu'), line(all, 'Không mất tàu nào'), line(fast, `Xong trong ${R.LEVELS[L].par} lượt (bạn dùng ${s.turn})`),
      el('p', `Thu được ${got} vàng. Ghé xưởng tàu để nâng cấp.`)],
      [{ label: 'Về cảng', go: harbor }, { label: 'Chơi lại ải này', go: () => { if (mine === run) enter(L); } }]);
    onEsc = harbor;
  }

  // ---- Hoạt cảnh ----
  const speed = CALM ? 0.35 : 1;
  function tween(ms, fn) {
    const mine = run;
    return new Promise(done => {
      const t0 = performance.now();
      (function step(t) {
        if (mine !== run) return done();
        const p = Math.min(1, Math.max(0, (t - t0) / (ms * speed)));
        fn(p); p < 1 ? requestAnimationFrame(step) : done();
      })(t0);
    });
  }
  const inView = (x, y) => s.units.some(u => u.side === 'p' && view.u[u.id].hp > 0 && R.sees(view.u[u.id].x, view.u[u.id].y, u.vis, x, y));
  function look(u) {
    const v = view.u[u.id], x = Math.round(v.x), y = Math.round(v.y);
    for (let i = 0; i < view.seen.length; i++) if (!view.seen[i] && R.sees(x, y, u.vis, i % s.w, Math.floor(i / s.w))) view.seen[i] = true;
  }
  function float(x, y, text, color) { view.fx.push({ x, y, text, color, t: performance.now() }); }
  async function play(list, mine) {
    paint();
    for (const e of list) {
      if (mine !== run) return;
      const u = e.id && R.byId(s, e.id), v = e.id && view.u[e.id];
      if (e.t === 'move') {
        const own = u.side === 'p';
        if (!own && !e.path.some(p => inView(p[0], p[1]))) { [v.x, v.y] = e.path[e.path.length - 1]; continue; }
        if (e.how === 'warp') {
          sfx.warp();
          await tween(240, p => { v.scale = 1 - p; });
          if (mine !== run) return;
          [v.x, v.y] = e.path[1]; look(u);
          await tween(240, p => { v.scale = p; }); continue;
        }
        sfx.sail();
        for (let i = 1; i < e.path.length; i++) {
          const [ax, ay] = e.path[i - 1], [bx, by] = e.path[i];
          if (bx !== ax) v.face = Math.sign(bx - ax);
          await tween(e.how === 'drift' ? 95 : 120, p => { v.x = ax + (bx - ax) * p; v.y = ay + (by - ay) * p; });
          if (mine !== run) return;
          if (own) look(u);
        }
      } else if (e.t === 'shot') {
        const [tx, ty] = e.to; if (tx !== v.x) v.face = Math.sign(tx - v.x);
        sfx.shot(); const ball = { x: v.x, y: v.y, ball: true }; view.fx.push(ball);
        await tween(200, p => { ball.x = v.x + (tx - v.x) * p; ball.y = v.y + (ty - v.y) * p - Math.sin(p * Math.PI) * 0.25; });
        if (mine !== run) return;
        view.fx.splice(view.fx.indexOf(ball), 1);
      } else if (e.t === 'hurt') {
        v.hp = e.hp; float(v.x, v.y, '−' + e.n, '#ff6b57'); sfx.hurt(); paint();
        await tween(220, p => { v.flash = 1 - p; });
      } else if (e.t === 'heal') {
        v.hp = e.hp; if (e.n) { float(v.x, v.y, '+' + e.n, '#7fe0a8'); sfx.heal(); } paint(); await tween(260, () => {});
      } else if (e.t === 'sink') {
        sfx.sink(); await tween(420, p => { v.a = 1 - p; v.scale = 1 - p * 0.4; }); if (mine !== run) return; v.scale = 0;
        if (u.side === 'e') { float(v.x, v.y, '+' + R.KINDS[u.kind].gold + ' vàng', '#f2b84b'); view.gold += R.KINDS[u.kind].gold; paint(); }
      } else if (e.t === 'pick') {
        delete view.items[e.y * s.w + e.x]; sfx.pick(); view.gold = s.gold; view.keys = s.keys;
        float(e.x, e.y, { g: '+15 vàng', k: 'Mảnh hải đồ', '+': 'Sửa tàu' }[e.kind], '#ffe08a'); paint(); await tween(200, () => {});
      } else if (e.t === 'wake') {
        if (inView(v.x, v.y)) { float(v.x, v.y, '!', '#ff6b57'); sfx.wake(); await tween(240, () => {}); }
      } else if (e.t === 'mark') { view.marks = e.tiles; if (e.tiles.length) { sfx.ink(); await tween(260, () => {}); } }
      else if (e.t === 'blast') {
        sfx.ink(); view.blast = { tiles: e.tiles, p: 0 }; view.marks = [];
        await tween(340, p => { view.blast && (view.blast.p = p); }); if (mine !== run) return; view.blast = null;
      } else if (e.t === 'treasure') { float(e.x, e.y, 'Kho báu!', '#ffe08a'); await tween(650, p => { v.scale = 1 + Math.sin(p * Math.PI) * 0.25; }); }
    }
    if (mine === run) await tween(120, () => {});
  }

  // ---- Vẽ bàn ----
  const cv = $('board'), g = cv.getContext('2d');
  let T = 40, dpr = 1;
  function size() {
    if (!s) return;
    const box = $('stage').getBoundingClientRect();
    T = Math.max(24, Math.min(76, Math.floor(Math.min(box.width / s.w, box.height / s.h))));
    dpr = Math.min(3, devicePixelRatio || 1);
    cv.width = Math.round(T * s.w * dpr); cv.height = Math.round(T * s.h * dpr);
    cv.style.width = T * s.w + 'px'; cv.style.height = T * s.h + 'px';
  }
  addEventListener('resize', size);
  new ResizeObserver(size).observe($('stage'));
  const at = (x, y, fn) => { g.save(); g.translate(x + 0.5, y + 0.5); fn(); g.restore(); };
  const box = (x, y, fill, edge, inset = 0.05) => {
    g.beginPath(); g.rect(x + inset, y + inset, 1 - inset * 2, 1 - inset * 2);
    if (fill) { g.fillStyle = fill; g.fill(); }
    if (edge) { g.strokeStyle = edge; g.lineWidth = 0.045; g.stroke(); }
  };
  function frame(now) {
    if (!s || !view) return;
    const mine = run, t = CALM ? 0 : now / 1000, W = s.w, H = s.h;
    g.setTransform(T * dpr, 0, 0, T * dpr, 0, 0); g.clearRect(0, 0, W, H);
    const land = (x, y) => x < 0 || y < 0 || x >= W || y >= H || R.tile(s, x, y) === '#';
    const each = fn => { for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) fn(x, y, R.tile(s, x, y), y * W + x); };
    each((x, y) => at(x, y, () => Art.water(g, x, y, t)));
    g.strokeStyle = 'rgba(12,48,70,.22)'; g.lineWidth = 0.02; g.beginPath();
    for (let x = 1; x < W; x++) { g.moveTo(x, 0); g.lineTo(x, H); } for (let y = 1; y < H; y++) { g.moveTo(0, y); g.lineTo(W, y); } g.stroke();
    for (const layer of [0, 1, 2]) each((x, y, c) => { if (c === '#') at(x, y, () => Art.island(g, x, y, (dx, dy) => land(x + dx, y + dy), layer)); });
    each((x, y, c) => {
      if (c === 'r') at(x, y, () => Art.reef(g, x, y));
      else if (c === 'O') at(x, y, () => Art.whirl(g, t));
      else if ('<>^v'.includes(c)) at(x, y, () => Art.flow(g, ...{ '>': [1, 0], '<': [-1, 0], '^': [0, -1], v: [0, 1] }[c], t));
    });
    each((x, y, c, i) => { if (view.items[i]) at(x, y, () => { g.translate(0, Math.sin(t * 2 + x) * 0.03); Art.item(g, view.items[i], t); }); });

    // Vùng đã biết nhưng ngoài tầm nhìn thì tối đi
    each((x, y) => { if (!inView(x, y)) box(x, y, 'rgba(27,33,69,.34)', null, -0.005); });

    const u = cur(), idle = !busy && !s.over;
    if (idle) {
      const red = new Set();
      const show = inspect ? [R.byId(s, inspect)] : danger ? R.alive(s, 'e').filter(e => R.visible(s, e.x, e.y)) : [];
      show.forEach(e => R.threat(s, e).forEach(k => red.add(k)));
      red.forEach(k => { if (view.seen[k]) box(k % W, Math.floor(k / W), 'rgba(255,75,60,.34)', 'rgba(255,107,87,.7)', 0.03); });
      if (u && !u.done && !inspect) {
        if (!u.moved && !fixing) for (const [k, c] of R.reach(s, u)) if (k >= 0 && c.d) {
          const bad = R.tile(s, c.x, c.y) === 'r' && u.kind !== 'scout';
          box(c.x, c.y, bad ? 'rgba(242,184,75,.4)' : 'rgba(238,243,244,.3)', bad ? '#f2b84b' : 'rgba(238,243,244,.85)', 0.07);
        }
        if (fixing) R.repairable(s, u).forEach(o => box(o.x, o.y, 'rgba(127,224,168,.35)', '#7fe0a8', 0.04));
      }
    }
    view.marks.forEach(k => { if (view.seen[k]) at(k % W, Math.floor(k / W), () => Art.ink(g, t)); });
    if (R.treasureKnown(s) && !busy || view.seen[s.treasure.y * W + s.treasure.x]) view.gem = true;

    // Sương: phần hải đồ chưa khám phá
    each((x, y, c, i) => { view.fog[i] += ((view.seen[i] ? 0 : 1) - view.fog[i]) * (CALM ? 1 : 0.14); });
    g.save(); g.beginPath();
    each((x, y, c, i) => { if (view.fog[i] > 0.03) { const f = Math.min(1, view.fog[i] * 1.02), p = (1 - f) / 2; g.rect(x + p - 0.005, y + p - 0.005, f + 0.01, f + 0.01); } });
    g.clip(); g.fillStyle = '#262e5c'; g.fillRect(0, 0, W, H);
    g.strokeStyle = '#3b457c'; g.lineWidth = 0.025; g.beginPath();
    for (const [cx, cy] of [[W * 0.22, H * 0.3], [W * 0.8, H * 0.72]]) for (let i = 0; i < 16; i++) { g.moveTo(cx, cy); g.lineTo(cx + Math.cos(i * Math.PI / 8) * 20, cy + Math.sin(i * Math.PI / 8) * 20); }
    g.stroke(); g.restore();
    if (view.gem && s.over !== 'win') at(s.treasure.x, s.treasure.y, () => Art.item(g, 'T', t));

    // Tàu
    const order = s.units.slice().sort((a, b) => view.u[a.id].y - view.u[b.id].y);
    const aim = idle && u && !u.done && !fixing ? R.targets(s, u) : [];
    for (const o of order) {
      const v = view.u[o.id];
      if (v.scale <= 0 || (o.side === 'e' && !inView(Math.round(v.x), Math.round(v.y)))) continue;
      at(v.x, v.y, () => {
        if (o.id === sel) { g.beginPath(); g.ellipse(0, 0.2, 0.46, 0.24, 0, 0, 7); g.strokeStyle = '#f2b84b'; g.lineWidth = 0.055; g.stroke(); }
        g.save(); g.globalAlpha = v.a * (o.side === 'p' && o.done && !busy ? 0.6 : 1);
        g.translate(0, Math.sin(t * 2 + o.x * 2) * 0.02); g.scale(v.scale, v.scale); Art.unit(g, o.kind, t, v.face); g.restore();
        if (v.flash > 0) { g.globalAlpha = v.flash * 0.7; Art.disc(g, '#fff', 0, 0, 0.42); g.globalAlpha = 1; }
        const n = o.max, w = Math.min(0.84, n * 0.13), low = v.hp <= 2 && o.side === 'p';
        g.fillStyle = '#1b2145'; g.fillRect(-w / 2 - 0.03, 0.37, w + 0.06, 0.13);
        for (let i = 0; i < n; i++) { g.fillStyle = i < v.hp ? (o.side === 'e' || low ? '#ff6b57' : '#7fe0a8') : '#46508a'; g.fillRect(-w / 2 + i * w / n + 0.008, 0.4, w / n - 0.016, 0.07); }
        if (aim.includes(o)) {
          const r = 0.46 + (CALM ? 0 : Math.sin(now / 160) * 0.02); g.strokeStyle = '#ff6b57'; g.lineWidth = 0.06;
          for (let i = 0; i < 4; i++) { g.beginPath(); g.arc(0, 0, r, i * Math.PI / 2 + 0.3, i * Math.PI / 2 + 1.27); g.stroke(); }
        }
      });
    }
    if (view.blast) view.blast.tiles.forEach(k => at(k % W, Math.floor(k / W), () => { g.globalAlpha = 1 - view.blast.p; Art.disc(g, '#1b1030', 0, 0, 0.3 + view.blast.p * 0.4); g.globalAlpha = 1; }));
    view.fx = view.fx.filter(f => f.ball || now - f.t < 950);
    for (const f of view.fx) {
      if (f.ball) { Art.disc(g, '#1b2145', f.x + 0.5, f.y + 0.5, 0.09); continue; }
      const p = Math.max(0, (now - f.t) / 950); g.globalAlpha = p > 0.6 ? (1 - p) / 0.4 : 1;
      g.font = '800 0.36px "Alegreya Sans", sans-serif'; g.textAlign = 'center'; g.lineJoin = 'round';
      const half = g.measureText(f.text).width / 2 + 0.05, fx = Math.max(half, Math.min(W - half, f.x + 0.5)), fy = Math.max(0.4, f.y + 0.2 - p * 0.45);
      g.strokeStyle = '#1b2145'; g.lineWidth = 0.1; g.strokeText(f.text, fx, fy); g.fillStyle = f.color; g.fillText(f.text, fx, fy); g.globalAlpha = 1;
    }
    if (cursor && document.activeElement === cv) box(cursor.x, cursor.y, null, '#f2b84b', 0.03);
    if (mine === run) requestAnimationFrame(frame);
  }

  cv.addEventListener('click', e => {
    if (!s) return;
    const b = cv.getBoundingClientRect(), x = Math.floor((e.clientX - b.left) / T), y = Math.floor((e.clientY - b.top) / T);
    if (x >= 0 && y >= 0 && x < s.w && y < s.h) { cursor = null; tap(x, y); }
  });
  addEventListener('keydown', e => {
    if (!s || $('dlg').open || e.ctrlKey || e.metaKey || e.altKey) return;
    const mv = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key];
    if (mv) {
      e.preventDefault(); cv.focus();
      const c = cursor || cur() || s.treasure && R.alive(s, 'p')[0];
      cursor = { x: Math.max(0, Math.min(s.w - 1, c.x + mv[0])), y: Math.max(0, Math.min(s.h - 1, c.y + mv[1])) };
    } else if (e.key === 'Enter' && document.activeElement === cv && cursor) { e.preventDefault(); tap(cursor.x, cursor.y); }
    else if ('123'.includes(e.key) && !busy) { note = ''; choose(['scout', 'war', 'salvager'][e.key - 1]); paint(); }
    else if (e.key.toLowerCase() === 'u') orders.undo();
    else if (e.key.toLowerCase() === 'e') orders.end();
  });

  // ---- Khởi động ----
  function boot(data) {
    try { adopt(JSON.parse(localStorage.getItem(KEY))); } catch (e) { /* chưa có bản lưu */ }
    if (data && data.save) adopt(data.save);
    pick = Math.min(R.LEVELS.length - 1, save.stars.filter(n => n > 0).length);
    const b = save.battle;
    // Chỉ nối lại trận nếu bản đồ của ải chưa đổi từ lúc lưu.
    if (b && R.LEVELS[b.level] && !b.over && JSON.stringify(R.start(b.level).grid) === JSON.stringify(b.grid)) enter(b.level, b);
    else harbor();
  }
  const hot = window.claude && window.claude.hot;
  if (hot && hot.snapshot) hot.snapshot(() => ({ save }));
  if (hot && hot.ready) hot.ready(boot); else boot(hot && hot.data);
})();
