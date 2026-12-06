// Version JavaScript du moteur de notes (identique à grading.ts) — utilisée par le serveur de test.
export const DEFAULT_CONFIG = {
  scale: 20, decimals: 2,
  typeWeights: { devoir: 1, composition: 1, examen: 1 },
  passMark: 10, rankingTies: "shared",
  appreciations: [
    { min: 90, label: "Excellent" }, { min: 80, label: "Très bien" }, { min: 70, label: "Bien" },
    { min: 60, label: "Assez bien" }, { min: 50, label: "Passable" },
    { min: 35, label: "Insuffisant" }, { min: 0, label: "Très insuffisant" },
  ],
};
export function round(n, d) { const f = 10 ** d; return Math.round((n + Number.EPSILON) * f) / f; }
export function subjectAverage(scores, cfg = DEFAULT_CONFIG) {
  const byType = new Map();
  for (const s of scores) {
    if (s.value === null || s.value === undefined) continue;
    if (s.max <= 0) throw new Error("Barème invalide");
    if (s.value < 0 || s.value > s.max) throw new Error(`Note hors barème : ${s.value}/${s.max}`);
    const a = byType.get(s.type) ?? []; a.push((s.value / s.max) * cfg.scale); byType.set(s.type, a);
  }
  let num = 0, den = 0;
  for (const [type, vals] of byType) {
    const w = cfg.typeWeights[type] ?? 1;
    num += (vals.reduce((a, b) => a + b, 0) / vals.length) * w; den += w;
  }
  return den === 0 ? null : round(num / den, cfg.decimals);
}
export function generalAverage(subjects, cfg = DEFAULT_CONFIG) {
  let num = 0, den = 0;
  for (const s of subjects) { if (s.average === null) continue; num += s.average * s.coefficient; den += s.coefficient; }
  return den === 0 ? null : round(num / den, cfg.decimals);
}
export function rankStudents(list, cfg = DEFAULT_CONFIG) {
  const ranked = list.filter((x) => x.average !== null).sort((a, b) => b.average - a.average);
  const out = new Map();
  ranked.forEach((x, i) => {
    if (cfg.rankingTies === "sequential") out.set(x.id, i + 1);
    else out.set(x.id, i > 0 && ranked[i - 1].average === x.average ? out.get(ranked[i - 1].id) : i + 1);
  });
  return list.map((x) => ({ id: x.id, average: x.average, rank: out.get(x.id) ?? null }));
}
export function appreciation(avg, cfg = DEFAULT_CONFIG) {
  if (avg === null) return null;
  const pct = (avg / cfg.scale) * 100;
  const t = [...(cfg.appreciations ?? DEFAULT_CONFIG.appreciations)].sort((a, b) => b.min - a.min);
  return t.find((r) => pct >= r.min)?.label ?? null;
}
