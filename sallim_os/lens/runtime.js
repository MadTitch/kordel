/* 살림 × 이음 12-연산 순수 반응형 렌즈 런타임 (부품: order, number, fact, line).
 * 임의 JS 실행·외부 통신 불가. 모델이나 레시피가 만드는 것은 순수 JSON 스펙뿐이다. */
"use strict";

const N = x => x === null || x === undefined;

const OPS = {
  index: (l, x) => (N(x) ? null : l.indexOf(x)),
  add: (a, b) => (N(a) || N(b) ? null : a + b),
  sub: (a, b) => (N(a) || N(b) ? null : a - b),
  abs: a => (N(a) ? null : Math.abs(a)),
  lt: (a, b) => !N(a) && !N(b) && a < b,
  gt: (a, b) => !N(a) && !N(b) && a > b,
  eq: (a, b) => (N(a) && N(b)) || a === b,
  not: a => !a,
  and: (a, b) => a && b,
  sum: (r, f) => r.reduce((s, x) => s + x[f], 0),
  count: (r, f) => r.filter(x => x[f]).length,
  sumTo: (o, r, f, id) => {
    let s = 0;
    for (const k of o) {
      s += r.find(x => x.id === k)[f];
      if (k === id) break;
    }
    return s;
  }
};

function evaluateSpec(spec, stateOverride) {
  const st = structuredClone(stateOverride || spec.inputs);
  if (!stateOverride && spec.teacher_only) {
    Object.assign(st, structuredClone(spec.teacher_only));
  }
  let left = 50000;
  function ev(x, env) {
    if (--left < 0) throw Error("셈이 너무 크다");
    if (typeof x === "string" && x[0] === "$") {
      let v = env;
      for (const k of x.slice(1).split(".")) v = N(v) ? null : v[k];
      return v;
    }
    if (!Array.isArray(x)) return x;
    const f = Object.hasOwn(OPS, x[0]) && OPS[x[0]];
    if (!f) throw Error("없는 셈법: " + x[0]);
    return f(...x.slice(1).map(y => ev(y, env)));
  }
  const O = spec.board.find(p => p.part === "order");
  const rows = st[O.of].map(id => {
    const env = { ...st, 줄: st[O.rows].find(r => r.id === id) };
    for (const k in spec.each) env[k] = ev(spec.each[k], env);
    return env;
  });
  const all = { ...st, 줄들: rows };
  for (const k in spec.once) all[k] = ev(spec.once[k], all);
  const F = {
    분초: s => {
      const a = Math.abs(s), m = Math.floor(a / 60), r = a % 60;
      return (s < 0 ? "-" : "") + [m ? m + "분" : "", r || !m ? r + "초" : ""].filter(Boolean).join(" ");
    },
    원: s => Number(s).toLocaleString("ko-KR") + "원"
  };
  const say = (t, env) =>
    t.replace(/\{f:([^}|]+)\|?([^}]*)\}/g, (_, k, fmt) => {
      let v = env;
      for (const p of k.split(".")) v = v[p];
      return fmt ? F[fmt](v) : String(v);
    });
  const pick = (t, env) =>
    typeof t === "string"
      ? say(t, env)
      : say(
          t.find(r => {
            left = 50000;
            return ev(r.if, env);
          }).say,
          env
        );
  return {
    rows,
    all,
    line: pick(spec.line, all),
    rowTexts: rows.map(r => pick(spec.row, r)),
    sheetTexts: spec.sheet.map(p => ({ label: p.label, text: pick(p.say, all) }))
  };
}

function make(spec, root, doc) {
  const st = structuredClone(spec.inputs);
  Object.assign(st, structuredClone(spec.teacher_only || {}));
  const undo = [];

  const el = (t, a = {}, ...c) => {
    const e = doc.createElement(t);
    for (const k in a) k in e && k !== "list" ? (e[k] = a[k]) : e.setAttribute(k, a[k]);
    e.append(...c);
    return e;
  };
  const live = el("p", { className: "sr" });
  live.setAttribute("aria-live", "polite");
  const line = el("p", { className: "line" });
  const sheet = el("dl", { className: "sheet" });
  const board = el("div", { className: "board" });
  const back = el("button", {
    type: "button",
    textContent: "되돌리기",
    onclick: () => {
      const p = undo.pop();
      if (!p) return;
      st[p.k] = p.old;
      draw("되돌렸습니다. ");
    }
  });

  let list;
  function set(k, v, msg) {
    undo.push({ k, old: structuredClone(st[k]) });
    st[k] = v;
    draw(msg);
  }
  function move(id, d) {
    const o = [...st[list.of]];
    const i = o.indexOf(id), j = i + d;
    if (j < 0 || j >= o.length) {
      live.textContent = d < 0 ? "맨 위입니다." : "맨 아래입니다.";
      return;
    }
    [o[i], o[j]] = [o[j], o[i]];
    set(list.of, o, `${j + 1}번째로 옮겼습니다. `);
  }
  function item(id) {
    const li = el("li", { id: "i-" + id });
    li.dataset.key = id;
    const up = el("button", { type: "button", textContent: "↑" });
    const dn = el("button", { type: "button", textContent: "↓" });
    up.dataset.key = id + ":up";
    dn.dataset.key = id + ":dn";
    up.onclick = () => move(id, -1);
    dn.onclick = () => move(id, 1);
    li.append(el("p", { className: "txt" }), el("p", { className: "why" }), el("span", { className: "till" }), el("span", { className: "mv" }, up, dn));
    return li;
  }

  for (const p of spec.board) {
    if (p.part === "order") {
      list = p;
      list.ol = el("ol");
      board.append(list.ol);
    } else if (p.part === "number") {
      const inp = el("input", { type: "number", min: p.min, max: p.max, step: p.step, value: st[p.of], id: "n-" + p.of });
      inp.onchange = () => {
        const v = Math.min(p.max, Math.max(p.min, +inp.value || p.min));
        inp.value = v;
        set(p.of, v, "");
      };
      p.input = inp;
      board.append(el("label", {}, p.label + " ", inp));
    } else {
      throw Error("없는 부품: " + p.part);
    }
  }
  for (const p of spec.sheet) {
    if (p.part !== "fact") throw Error("없는 부품: " + p.part);
    p.dd = el("dd");
    sheet.append(el("div", {}, el("dt", { textContent: p.label }), p.dd));
  }

  function draw(msg) {
    const res = evaluateSpec(spec, st);
    line.textContent = res.line;
    spec.sheet.forEach((p, idx) => {
      p.dd.textContent = res.sheetTexts[idx].text;
    });
    for (const p of spec.board) if (p.part === "number") p.input.value = st[p.of];
    const seen = new Set();
    res.rows.forEach((env, i) => {
      const id = env.줄.id;
      seen.add(id);
      let li = [...list.ol.children].find(x => x.dataset.key === id) || item(id);
      if (list.ol.children[i] !== li) list.ol.insertBefore(li, list.ol.children[i] || null);
      li.querySelector(".txt").textContent = env.줄[list.text];
      li.querySelector(".why").textContent = res.rowTexts[i];
      li.querySelector(".till").textContent = "누적 " + env[list.time] + (list.unit || "분");
      li.classList.toggle("off", !!env.지시함 && !env.이어짐);
    });
    [...list.ol.children].forEach(x => seen.has(x.dataset.key) || x.remove());
    back.disabled = !undo.length;
    if (msg !== undefined) live.textContent = msg + line.textContent;
  }

  root.append(
    el("h2", { textContent: spec.title }),
    el("section", { "aria-label": "한 줄" }, line),
    el("section", { "aria-label": "한 장" }, sheet),
    el("section", { "aria-label": "한 판" }, board, back),
    live
  );
  draw();
  return { st, move, derive: () => evaluateSpec(spec, st), undo: () => back.onclick() };
}

if (typeof module !== "undefined") {
  module.exports = { make, OPS, evaluateSpec };
} else if (typeof document !== "undefined" && document.getElementById("spec")) {
  window.board = make(
    JSON.parse(document.getElementById("spec").textContent),
    document.getElementById("app"),
    document
  );
}
