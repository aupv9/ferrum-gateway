// Tự chơi từng ải bằng beam search, không nâng cấp gì: node solve.js [độ rộng] [ải 1-8]
// Máy nhìn xuyên sương, nên kết quả chứng minh ải thắng được, không đo độ khó với người chơi.
const R = require('./rules.js');
const WIDTH = +process.argv[2] || 1200, ONLY = +process.argv[3] || 0, MAX_TURNS = 30;

const fields = new Map();
function dField(s, u, x, y) {
  const k = [s.level, u.kind, x, y].join();
  if (!fields.has(k)) fields.set(k, R.field(s, u, [{ x, y }]));
  return fields.get(k);
}
const far = (d, s, u) => Math.min(d[u.y * s.w + u.x], 40);
function score(s) {
  if (s.over === 'win') return 1e6 + R.alive(s, 'p').length * 100;
  if (s.over === 'lose') return -1e6;
  const mine = R.alive(s, 'p'), foes = R.alive(s, 'e'), sal = mine.find(u => u.kind === 'salvager');
  let v = s.keys * 60 - far(dField(s, sal, s.treasure.x, s.treasure.y), s, sal) * (foes.some(e => e.kind === 'kraken') ? 1 : 7);
  for (const [k, c] of Object.entries(s.items)) if (c === 'k')
    v -= Math.min(...mine.map(u => far(dField(s, u, k % s.w, Math.floor(k / s.w)), s, u))) * 2;
  mine.forEach(u => { v += 70 + u.hp * 5; });
  foes.forEach(e => { v -= 8 + e.hp * (e.kind === 'kraken' ? 12 : 4); });
  const boss = foes.find(e => e.kind === 'kraken'), war = mine.find(u => u.kind === 'war');
  if (boss && war) v -= far(dField(s, war, boss.x, boss.y), s, war) * 3;
  return v;
}
const sig = s => s.units.map(u => u.hp > 0 ? [u.x, u.y, u.hp].join() : '-').join(';') + s.keys + Object.keys(s.items) + s.marks + s.over;
function options(s, kind) {
  const u = s.units.find(o => o.kind === kind);
  if (!u || u.hp <= 0 || s.over) return [s];
  const out = [];
  for (const [k, c] of R.reach(s, u)) {
    if (k < 0) continue;
    const a = R.clone(s);
    if (c.d && !R.move(a, u.id, c.x, c.y)) throw Error('nước đi hợp lệ bị từ chối');
    out.push(a);
    const v = R.byId(a, u.id);
    if (v.hp <= 0) continue;
    for (const t of R.targets(a, v)) { const b = R.clone(a); R.attack(b, u.id, t.id); out.push(b); }
    for (const t of R.repairable(a, v)) { const b = R.clone(a); R.repair(b, u.id, t.id); out.push(b); }
    if (!R.salvageBlock(a, v)) { const b = R.clone(a); R.salvage(b, u.id); out.push(b); }
  }
  return out;
}
function prune(list, n) {
  const best = new Map();
  for (const s of list) { const k = sig(s); if (!best.has(k)) best.set(k, [score(s), s]); }
  return [...best.values()].sort((a, b) => b[0] - a[0]).slice(0, n).map(x => x[1]);
}
let failed = 0;
R.LEVELS.forEach((L, i) => {
  if (ONLY && ONLY !== i + 1) return;
  if (new Set(L.map.map(r => r.length)).size > 1) throw Error('bản đồ lệch hàng: ' + L.name);
  let beam = [R.start(i)], win = null;
  for (let t = 0; t < MAX_TURNS && !win && beam.length; t++) {
    let all = [];
    for (const order of [['scout', 'war', 'salvager'], ['war', 'salvager', 'scout']]) {
      let cur = beam;
      for (const k of order) cur = prune(cur.flatMap(s => options(s, k)), WIDTH);
      all = all.concat(cur);
    }
    win = prune(all.filter(s => s.over === 'win'), 1)[0];
    all.forEach(s => { if (!s.over) R.endTurn(s); });
    beam = prune(all.filter(s => !s.over), WIDTH);
  }
  if (!win) failed++;
  console.log(`Ải ${i + 1} ${L.name}: ` + (win ? `thắng ở lượt ${win.turn} (mốc ${L.par}), còn ${R.alive(win, 'p').length} tàu, ${R.stars(win)} sao, ${win.gold} vàng` : 'KHÔNG THẮNG ĐƯỢC'));
});
process.exit(failed ? 1 : 0);
