import { test } from "node:test";
import assert from "node:assert/strict";
import { xpTotal, xpNivel } from "../netlify/lib/core.mts";

const plano = { plans: [{ id: "p", treinos: [{}, {}, {}] }], activePlanId: "p" };
const t = (date: string, extra: any = {}) => ({ id: date + Math.random(), date, ts: Date.parse(date + "T10:00:00Z"), kind: "treino", seriesLogadas: 10, seriesTotal: 12, ...extra });

test("treino do plano +100, só 1 por dia, só com série marcada; outra atividade não conta", () => {
  const rec = { ...plano, sessoes: [t("2026-11-02"), t("2026-11-02"), t("2026-11-04", { seriesLogadas: 0 }), { date: "2026-11-05", kind: "corrida", ts: 1 }] };
  assert.equal(xpTotal(rec), 100);
});

test("PSE + RIR +20, treino perfeito +10, meta da semana +50 uma vez", () => {
  const rec = { ...plano, sessoes: [
    t("2026-11-02", { pse: 7, rirLog: [{ exercicio: "X", rir: "2" }] }),                                     // 120
    t("2026-11-03", { pse: 8, rirLog: [{ exercicio: "X", rir: "2" }], seriesLogadas: 12, cargasLog: [{ exercicio: "X", valor: "50" }] }), // 130
    t("2026-11-05"),                                                                                          // 100 + 50 (3 de 3)
    t("2026-11-06"),                                                                                          // 100 (meta já paga)
  ] };
  assert.equal(xpTotal(rec), 120 + 130 + 150 + 100);
});

test("níveis: 0 / 800 / 2000 / 4000 / 7000 / 11000 / 16000 / 22000", () => {
  const n = (k: number) => ({ ...plano, plans: [{ id: "p", treinos: [{}, {}, {}, {}, {}, {}, {}] }], sessoes: Array.from({ length: k }, (_, i) => t(new Date(Date.UTC(2026, 0, 1 + i * 2)).toISOString().slice(0, 10))) });
  assert.equal(xpNivel(n(7)), 1);   // 700 (meta 5: semanas com 3-4 treinos não batem)
  assert.equal(xpNivel(n(8)), 2);   // 800
  assert.equal(xpNivel({ sessoes: [] }), 1);
  assert.equal(xpNivel(n(110)), 6);  // 11.000
  assert.equal(xpNivel(n(220)), 8);  // 22.000
});
