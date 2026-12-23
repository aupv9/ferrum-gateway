// Luật chơi "Hải Đồ Thất Lạc". Không đụng tới giao diện, không dùng số ngẫu nhiên:
// cùng một nước đi luôn cho cùng một kết quả, nên solve.js có thể tự chơi thử từng ải.
const Rules = (() => {
  'use strict';

  // Ký hiệu bản đồ:
  //  . nước   # đảo   r san hô   < > ^ v dòng chảy   O xoáy nước (đi theo cặp)
  //  g thùng vàng   + thùng gỗ sửa tàu   k mảnh hải đồ   T kho báu
  //  1 trinh sát   2 chiến thuyền   3 tàu trục vớt
  //  p cướp biển   c tàu pháo   s rắn biển   K Hắc Trảo
  const LEVELS = [
    { name: 'Vịnh Khởi Hành', par: 5,
      story: 'Bà ngoại để lại cho Lam nửa tấm hải đồ và ba con tàu cũ. Rương đầu tiên nằm đâu đó phía bắc vịnh.',
      tip: 'Cho tàu trinh sát đi trước để xua sương. Chỉ tàu trục vớt mới kéo được kho báu, nên hãy giữ nó sống sót.',
      map: ['###..T.##','#....g..#','..##....#','..##.p...','........#','.g...#...','#.1......','##23.#..#'] },
    { name: 'Rạn San Hô Gãy', par: 6,
      story: 'Dân chài kể rằng đáy tàu nào lớn cũng rách khi qua đây. Tàu nhỏ thì lướt êm.',
      tip: 'San hô chặn tàu lớn lại và làm mất 1 máu. Trinh sát đi qua thoải mái.',
      map: ['#T.rr..g#','..rr....#','.p.r.#...','...r.##..','.r...p...','.rr...r..','.g#.rr..#','##.1..+.#','#.23.r.##'] },
    { name: 'Eo Dòng Xiết', par: 8,
      story: 'Nước ở eo này chảy xiết quanh năm. Cướp biển đậu tàu pháo ngay cửa ra.',
      tip: 'Dừng trên dòng chảy, tàu sẽ trôi theo tới cuối dòng. Nhặt đủ mảnh hải đồ thì vị trí kho báu mới hiện ra.',
      map: ['##.T...##','#...c...#','..g...p..','.####.##.','.#k.^..#.','...p^....','>>>>^.r..','.#....#g.','..1..##.+','#23..####'] },
    { name: 'Mắt Xoáy', par: 9,
      story: 'Hai xoáy nước nối với nhau bằng một hang ngầm. Mảnh hải đồ thứ hai nằm sau bức tường đảo.',
      tip: 'Dừng trên xoáy nước, tàu sẽ trồi lên ở xoáy còn lại.',
      map: ['k..#..T.#','.p.#.....','...#..c..','.O.#.g...','####.r.r.','..##.....','..g.##p..','.1...#..k','23....O..','#..r..+.#'] },
    { name: 'Hang Rắn Biển', par: 9,
      story: 'Đêm nào mặt nước cũng gợn dù không có gió. Có thứ gì đó đang ngủ dưới san hô.',
      tip: 'Rắn biển bơi 3 ô và băng qua san hô. Dụ từng con ra trước họng pháo của Sấm Đông.',
      map: ['#..T..###','#.s.s..##','...r...g#','.##.##...','.k#.#..r.','....r....','.r..s..k.','.rr...##.','g.......+','.1..r....','.23.##..#'] },
    { name: 'Pháo Đài Sương Mù', par: 9,
      story: 'Bốn tàu pháo gác cửa pháo đài. Chúng chỉ bắn thẳng, và không bắn xuyên đảo được.',
      tip: 'Tàu pháo bắn thẳng hàng 3 ô. Đứng chéo với nó hoặc nấp sau đảo rồi mới áp sát.',
      map: ['##..T..###','#.c...c..#','..#..#...k','.k#.r#....','...p....#.','.##..##...','.#g..p..k.','...c.#....','.r...#.p..','.1...+...#','#23..r..##'] },
    { name: 'Hạm Đội Cờ Đen', par: 11,
      story: 'Cả hạm đội Cờ Đen kéo tới giành ba mảnh hải đồ cuối cùng.',
      tip: 'Đừng đánh thức cả hạm đội cùng lúc. Địch chỉ đuổi theo khi tàu bạn tới gần hoặc khi bị bắn.',
      map: ['#k..p..T.#','...#..c...','.p.#.##..p','.......#..','##.^.r....','.k.^..s..k','.#.^.##...','...^....g.','.r..p.#...','.1.....#+.','23..g..##.'] },
    { name: 'Ngai Hắc Trảo', par: 13, boss: true,
      story: 'Kho báu cuối cùng nằm dưới bụng Hắc Trảo, con quái đã kéo tàu của bà ngoại xuống đáy.',
      tip: 'Ô có dấu mực sẽ nổ ở lượt địch kế tiếp: hãy dời tàu đi. Phải hạ Hắc Trảo mới trục vớt được.',
      map: ['##..T...##','#...K....#','..........','.#.r..r.#.','k..s..s..k','.#......#.','...O.p....','g.##..##.+','....#.....','.1....O..g','23..r...##'] },
  ];

  const KINDS = {
    scout:    { side: 'p', name: 'Chim Én',   role: 'Trinh sát',    hp: 4, move: 5, vis: 4, dmg: 1, range: 2, shape: 'near' },
    war:      { side: 'p', name: 'Sấm Đông',  role: 'Chiến thuyền', hp: 7, move: 3, vis: 2, dmg: 3, range: 3, shape: 'line' },
    salvager: { side: 'p', name: 'Rùa Đá',    role: 'Trục vớt',     hp: 6, move: 3, vis: 2, dmg: 1, range: 1, shape: 'near' },
    pirate:   { side: 'e', name: 'Cướp biển', hp: 3, move: 2, dmg: 2, range: 1, shape: 'near', aggro: 4, gold: 10 },
    gunboat:  { side: 'e', name: 'Tàu pháo',  hp: 4, move: 1, dmg: 3, range: 3, shape: 'line', aggro: 5, gold: 15 },
    serpent:  { side: 'e', name: 'Rắn biển',  hp: 5, move: 3, dmg: 2, range: 1, shape: 'near', aggro: 4, gold: 15 },
    kraken:   { side: 'e', name: 'Hắc Trảo',  hp: 14, move: 0, dmg: 2, range: 1, shape: 'near', aggro: 5, gold: 100 },
  };
  const SPAWN = { 1: 'scout', 2: 'war', 3: 'salvager', p: 'pirate', c: 'gunboat', s: 'serpent', K: 'kraken' };
  const DIRS = [[1, 0], [-1, 0], [0, 1], [0, -1]];
  const FLOW = { '>': [1, 0], '<': [-1, 0], '^': [0, -1], 'v': [0, 1] };
  const CRATE_GOLD = 15, INK_DMG = 2, INK_REACH = 6;

  const UPGRADES = {
    hull:   { name: 'Vỏ tàu',   desc: '+1 máu cho cả ba tàu',                   cost: [40, 70, 100] },
    cannon: { name: 'Đại bác',  desc: '+1 sát thương cho Sấm Đông',             cost: [60, 110] },
    sail:   { name: 'Buồm',     desc: '+1 ô đi cho Sấm Đông và Rùa Đá',         cost: [90] },
    glass:  { name: 'Ống nhòm', desc: '+1 tầm nhìn cho cả ba tàu',              cost: [30, 50] },
    kit:    { name: 'Đồ nghề',  desc: 'Rùa Đá sửa được 3 máu thay vì 2',        cost: [50] },
  };

  const dist = (a, b) => Math.abs(a.x - b.x) + Math.abs(a.y - b.y);
  const inside = (s, x, y) => x >= 0 && y >= 0 && x < s.w && y < s.h;
  const tile = (s, x, y) => s.grid[y][x];
  const unitAt = (s, x, y) => s.units.find(u => u.hp > 0 && u.x === x && u.y === y);
  const byId = (s, id) => s.units.find(u => u.id === id);
  const alive = (s, side) => s.units.filter(u => u.hp > 0 && u.side === side);

  function start(level, up = {}) {
    const L = LEVELS[level];
    const s = { level, w: L.map[0].length, h: L.map.length, grid: [], items: {}, units: [], treasure: null,
      keys: 0, keysTotal: 0, turn: 1, gold: 0, seen: [], marks: [], over: null };
    s.seen = new Array(s.w * s.h).fill(false);
    L.map.forEach((row, y) => {
      let out = '';
      [...row].forEach((c, x) => {
        if (SPAWN[c]) {
          const kind = SPAWN[c], K = KINDS[kind];
          const u = { id: kind + '-' + x + '-' + y, kind, side: K.side, x, y, hp: K.hp, max: K.hp, move: K.move,
            vis: K.vis || 0, dmg: K.dmg, range: K.range, moved: false, done: false, awake: false };
          if (K.side === 'p') {
            u.hp = u.max += up.hull || 0;
            u.vis += up.glass || 0;
            if (kind === 'war') u.dmg += up.cannon || 0;
            if (kind !== 'scout') u.move += up.sail || 0;
            if (kind === 'salvager') u.fix = 2 + (up.kit || 0);
          }
          s.units.push(u); out += '.';
        } else if (c === 'T') { s.treasure = { x, y }; out += '.'; }
        else if ('g+k'.includes(c)) { s.items[y * s.w + x] = c; if (c === 'k') s.keysTotal++; out += '.'; }
        else out += c;
      });
      s.grid.push(out);
    });
    alive(s, 'p').forEach(u => reveal(s, u.x, u.y, u.vis));
    return s;
  }

  function clone(s) {
    return { ...s, items: { ...s.items }, units: s.units.map(u => ({ ...u })), seen: s.seen.slice(), marks: s.marks.slice() };
  }

  const sees = (x, y, vis, tx, ty) => (tx - x) ** 2 + (ty - y) ** 2 <= (vis + 0.5) ** 2;
  function reveal(s, x, y, vis) {
    let fresh = 0;
    for (let ty = Math.max(0, y - vis); ty <= Math.min(s.h - 1, y + vis); ty++)
      for (let tx = Math.max(0, x - vis); tx <= Math.min(s.w - 1, x + vis); tx++)
        if (!s.seen[ty * s.w + tx] && sees(x, y, vis, tx, ty)) { s.seen[ty * s.w + tx] = true; fresh++; }
    return fresh;
  }
  const visible = (s, x, y) => s.units.some(u => u.side === 'p' && u.hp > 0 && sees(u.x, u.y, u.vis, x, y));

  function canEnter(s, u, x, y) {
    if (!inside(s, x, y)) return false;
    const t = tile(s, x, y);
    if (t === '#') return false;
    if (u.side === 'e' && (t === 'O' || (t === 'r' && u.kind !== 'serpent'))) return false;
    return true;
  }
  const reefHurts = u => u.side === 'p' && u.kind !== 'scout';

  // Các ô đi tới được: Map(chỉ số ô -> { x, y, d, from })
  function reach(s, u) {
    const out = new Map([[u.y * s.w + u.x, { x: u.x, y: u.y, d: 0, from: -1, free: true }]]);
    const q = [u.y * s.w + u.x];
    for (let i = 0; i < q.length; i++) {
      const c = out.get(q[i]);
      if (c.d >= u.move) continue;
      const t = tile(s, c.x, c.y);
      if (c.d > 0 && ((t === 'r' && reefHurts(u)) || t === 'O')) continue;
      for (const [dx, dy] of DIRS) {
        const x = c.x + dx, y = c.y + dy, k = y * s.w + x;
        if (!canEnter(s, u, x, y) || out.has(k) || (u.side === 'p' && !s.seen[k])) continue;   // không đi vào ô còn sương
        const o = unitAt(s, x, y);
        if (o && o.side !== u.side) continue;
        out.set(k, { x, y, d: c.d + 1, from: q[i], free: !o });
        q.push(k);
      }
    }
    for (const [k, c] of [...out]) if (!c.free) { out.delete(k); out.set(~k, c); }   // giữ lại để lần đường đi
    return out;
  }
  function pathTo(s, r, x, y) {
    const path = [];
    let k = y * s.w + x;
    while (k !== -1) { const c = r.get(k) || r.get(~k); path.push([c.x, c.y]); k = c.from; }
    return path.reverse();
  }

  function clearLine(s, a, x, y) {
    const dx = Math.sign(x - a.x), dy = Math.sign(y - a.y);
    for (let cx = a.x + dx, cy = a.y + dy; cx !== x || cy !== y; cx += dx, cy += dy) if (tile(s, cx, cy) === '#') return false;
    return true;
  }
  function canHit(s, u, from, x, y) {
    const d = Math.abs(from.x - x) + Math.abs(from.y - y);
    if (d === 0 || d > u.range) return false;
    if (KINDS[u.kind].shape === 'line') return (from.x === x || from.y === y) && clearLine(s, from, x, y);
    return true;
  }
  const targets = (s, u) => s.units.filter(o => o.hp > 0 && o.side !== u.side && canHit(s, u, u, o.x, o.y) && (u.side === 'e' || visible(s, o.x, o.y)));
  const repairable = (s, u) => u.fix ? s.units.filter(o => o.hp > 0 && o.side === 'p' && o !== u && o.hp < o.max && dist(u, o) === 1) : [];

  function hurt(s, u, n, ev) {
    u.hp = Math.max(0, u.hp - n);
    u.awake = true;
    ev.push({ t: 'hurt', id: u.id, n, hp: u.hp });
    if (u.hp > 0) return;
    ev.push({ t: 'sink', id: u.id });
    if (u.side === 'e') {
      s.gold += KINDS[u.kind].gold;
      if (u.kind === 'kraken') { s.marks = []; ev.push({ t: 'mark', tiles: [] }); }
    } else if (u.kind === 'salvager') s.over = 'lose';
  }

  // Đi tới (x, y), rồi chịu tác động của dòng chảy, san hô, xoáy nước và nhặt đồ ở ô dừng.
  function move(s, id, x, y) {
    const u = byId(s, id), r = reach(s, u), ev = [];
    if (s.over || u.done || u.moved || !r.has(y * s.w + x) || (u.x === x && u.y === y)) return null;
    let fresh = 0, side = false;
    const step = (px, py) => { u.x = px; u.y = py; fresh += reveal(s, px, py, u.vis); };
    const path = pathTo(s, r, x, y);
    path.forEach(p => step(p[0], p[1]));
    ev.push({ t: 'move', id, path, how: 'sail' });
    const drift = [[u.x, u.y]];
    for (let i = 0; i < 30 && FLOW[tile(s, u.x, u.y)]; i++) {
      const [dx, dy] = FLOW[tile(s, u.x, u.y)], nx = u.x + dx, ny = u.y + dy;
      if (!canEnter(s, u, nx, ny) || unitAt(s, nx, ny)) break;
      step(nx, ny); drift.push([nx, ny]);
    }
    if (drift.length > 1) ev.push({ t: 'move', id, path: drift, how: 'drift' });
    if (tile(s, u.x, u.y) === 'O') {
      const ox = u.x, oy = u.y;
      for (let ty = 0; ty < s.h; ty++) for (let tx = 0; tx < s.w; tx++)
        if (tile(s, tx, ty) === 'O' && !(tx === ox && ty === oy) && !side && !unitAt(s, tx, ty)) {
          ev.push({ t: 'move', id, path: [[ox, oy], [tx, ty]], how: 'warp' });
          step(tx, ty); side = true;
        }
    }
    u.moved = true;
    if (tile(s, u.x, u.y) === 'r' && reefHurts(u)) { hurt(s, u, 1, ev); side = true; }
    const k = u.y * s.w + u.x, it = s.items[k];
    if (it && u.hp > 0) {
      side = true; delete s.items[k];
      ev.push({ t: 'pick', kind: it, x: u.x, y: u.y });
      if (it === 'g') s.gold += CRATE_GOLD;
      if (it === 'k') s.keys++;
      if (it === '+') { const n = Math.min(3, u.max - u.hp); u.hp += n; ev.push({ t: 'heal', id, n, hp: u.hp }); }
    }
    ev.undo = !fresh && !side;
    return ev;
  }

  function attack(s, id, targetId) {
    const u = byId(s, id), o = byId(s, targetId), ev = [];
    if (s.over || u.done || !targets(s, u).includes(o)) return null;
    ev.push({ t: 'shot', id, to: [o.x, o.y] });
    hurt(s, o, u.dmg, ev);
    u.done = true;
    return ev;
  }
  function repair(s, id, allyId) {
    const u = byId(s, id), o = byId(s, allyId);
    if (s.over || u.done || !repairable(s, u).includes(o)) return null;
    const n = Math.min(u.fix, o.max - o.hp);
    o.hp += n; u.done = true;
    return [{ t: 'heal', id: o.id, n, hp: o.hp }];
  }
  function wait(s, id) {
    const u = byId(s, id);
    if (s.over || u.done) return null;
    u.done = true;
    return [];
  }
  // null nếu trục vớt được, ngược lại là lý do chưa được.
  function salvageBlock(s, u) {
    if (u.kind !== 'salvager' || u.done || u.x !== s.treasure.x || u.y !== s.treasure.y) return 'far';
    if (s.keys < s.keysTotal) return 'keys';
    if (LEVELS[s.level].boss && s.units.some(o => o.kind === 'kraken' && o.hp > 0)) return 'boss';
    return null;
  }
  function salvage(s, id) {
    const u = byId(s, id);
    if (s.over || salvageBlock(s, u)) return null;
    u.done = true; s.over = 'win';
    return [{ t: 'treasure', id, x: u.x, y: u.y }];
  }
  const treasureKnown = s => s.seen[s.treasure.y * s.w + s.treasure.x] || (s.keysTotal > 0 && s.keys === s.keysTotal);

  // Khoảng cách đường biển từ mọi ô tới các ô đích, bỏ qua tàu thuyền.
  function field(s, u, goals) {
    const d = new Array(s.w * s.h).fill(Infinity), q = [];
    goals.forEach(g => { d[g.y * s.w + g.x] = 0; q.push([g.x, g.y]); });
    for (let i = 0; i < q.length; i++) for (const [dx, dy] of DIRS) {
      const x = q[i][0] + dx, y = q[i][1] + dy;
      if (canEnter(s, u, x, y) && d[y * s.w + x] === Infinity) { d[y * s.w + x] = d[q[i][1] * s.w + q[i][0]] + 1; q.push([x, y]); }
    }
    return d;
  }

  function endTurn(s) {
    const ev = [{ t: 'enemy' }];
    if (s.marks.length) {
      ev.push({ t: 'blast', tiles: s.marks });
      alive(s, 'p').filter(u => s.marks.includes(u.y * s.w + u.x)).forEach(u => hurt(s, u, INK_DMG, ev));
      s.marks = [];
    }
    for (const e of alive(s, 'e')) {
      if (s.over) break;
      const foes = alive(s, 'p');
      if (!e.awake && foes.some(f => dist(e, f) <= KINDS[e.kind].aggro)) { e.awake = true; ev.push({ t: 'wake', id: e.id }); }
      if (!e.awake) continue;
      const r = reach(s, e);
      let best = null;
      for (const [k, c] of r) if (k >= 0) for (const f of foes) if (canHit(s, e, c, f.x, f.y)) {
        const score = (f.hp <= e.dmg ? 100 : 0) + (f.kind === 'salvager' ? 3 : 0) - f.hp * 2 - c.d * 0.1 + (KINDS[e.kind].shape === 'line' ? dist(c, f) * 0.3 : 0);
        if (!best || score > best.score) best = { score, c, f };
      }
      let to = best && best.c;
      if (!to && e.move) {
        const d = field(s, e, foes);
        let bd = d[e.y * s.w + e.x];
        for (const [k, c] of r) if (k >= 0 && d[k] < bd) { bd = d[k]; to = c; }
      }
      if (to && (to.x !== e.x || to.y !== e.y)) {
        ev.push({ t: 'move', id: e.id, path: pathTo(s, r, to.x, to.y), how: 'sail' });
        e.x = to.x; e.y = to.y;
      }
      if (best) { ev.push({ t: 'shot', id: e.id, to: [best.f.x, best.f.y] }); hurt(s, best.f, e.dmg, ev); }
      if (e.kind === 'kraken' && !s.over) {
        const near = alive(s, 'p').filter(f => dist(e, f) <= INK_REACH).sort((a, b) => dist(e, a) - dist(e, b) || a.hp - b.hp)[0];
        if (near) {
          s.marks = [[0, 0], ...DIRS].map(([dx, dy]) => [near.x + dx, near.y + dy])
            .filter(([x, y]) => inside(s, x, y) && tile(s, x, y) !== '#').map(([x, y]) => y * s.w + x);
          ev.push({ t: 'mark', tiles: s.marks });
        }
      }
    }
    s.units.forEach(u => { u.moved = u.done = false; });
    if (!s.over) s.turn++;
    return ev;
  }

  // Những ô một kẻ địch có thể đánh tới ở lượt sau.
  function threat(s, e) {
    const out = new Set();
    for (const [k, c] of reach(s, e)) if (k >= 0)
      for (let y = Math.max(0, c.y - e.range); y <= Math.min(s.h - 1, c.y + e.range); y++)
        for (let x = Math.max(0, c.x - e.range); x <= Math.min(s.w - 1, c.x + e.range); x++)
          if (tile(s, x, y) !== '#' && canHit(s, e, c, x, y)) out.add(y * s.w + x);
    return out;
  }

  const stars = s => s.over !== 'win' ? 0 : 1 + (alive(s, 'p').length === 3 ? 1 : 0) + (s.turn <= LEVELS[s.level].par ? 1 : 0);

  return { LEVELS, KINDS, UPGRADES, start, clone, reach, pathTo, move, attack, repair, wait, salvage, salvageBlock, endTurn, targets,
    repairable, threat, treasureKnown, visible, sees, tile, unitAt, byId, alive, stars, field, dist, canHit };
})();
if (typeof module !== 'undefined') module.exports = Rules;
