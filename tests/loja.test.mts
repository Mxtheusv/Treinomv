import { test } from "node:test";
import assert from "node:assert/strict";
import { cria, personal } from "./ajuda.mts";

const auth = (t: string) => ({ Authorization: "Bearer " + t });
const t = (date: string, extra: any = {}) => ({ id: date, date, ts: Date.parse(date + "T10:00:00Z"), kind: "treino", seriesLogadas: 10, seriesTotal: 12, ...extra });
// 3 treinos antes do início dos raios (não contam) + 6 depois (100 cada; meta 3 por semana dá +50 em 2 semanas)
const sessoes = [t("2026-11-20"), t("2026-11-24"), t("2026-11-26"), t("2026-12-02"), t("2026-12-03"), t("2026-12-04"), t("2026-12-07"), t("2026-12-08"), t("2026-12-09")];
function base() { const x = cria({ version: 1, data: { students: { ana: { nome: "Ana Souza", plans: [{ id: "p", treinos: [{}, {}, {}] }], activePlanId: "p", sessoes } }, templates: [], leads: [] }, catalog: [] }); x.relogio.now = Date.UTC(2026, 11, 10, 15); return x; }

test("raios só contam a partir do início; saldo e itens", async () => {
  const r = await base().chama("/api/loja?slug=ana");
  assert.equal(r.body.ganhos, 700);
  assert.equal(r.body.saldo, 700);
  assert.equal(r.body.itens.find((i: any) => i.id === "cupom-prova").preco, 5000);
});

test("resgata com saldo, recusa sem saldo, personal entrega e aluno não pode marcar entregue", async () => {
  const s = base(); const tok = await personal(s);
  const ok = await s.post("/api/loja", { slug: "ana", item: "playlist" });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.saldo, 100);
  assert.equal((await s.post("/api/loja", { slug: "ana", item: "playlist" })).status, 409);
  const id = ok.body.resgate.id;
  assert.equal((await s.post("/api/loja", { slug: "ana", id, acao: "entregue" })).status, 403);
  const p = await s.chama("/api/loja?painel=1", { headers: auth(tok) });
  assert.equal(p.body.pendentes.length, 1);
  assert.equal((await s.post("/api/loja", { slug: "ana", id, acao: "entregue" }, auth(tok))).body.resgate.status, "entregue");
  assert.equal((await s.chama("/api/loja?painel=1", { headers: auth(tok) })).body.pendentes.length, 0);
});

test("cancelar devolve os raios e o estoque; estoque zerado bloqueia", async () => {
  const s = base(); const tok = await personal(s);
  await s.post("/api/loja", { estoque: { playlist: 1 } }, auth(tok));
  const r = await s.post("/api/loja", { slug: "ana", item: "playlist" });
  assert.equal(r.status, 200);
  assert.equal((await s.chama("/api/loja?slug=ana")).body.itens.find((i: any) => i.id === "playlist").estoque, 0);
  await s.post("/api/loja", { slug: "ana", id: r.body.resgate.id, acao: "cancelar" });
  const d = await s.chama("/api/loja?slug=ana");
  assert.equal(d.body.saldo, 700);
  assert.equal(d.body.itens.find((i: any) => i.id === "playlist").estoque, 1);
  await s.post("/api/loja", { estoque: { playlist: 0 } }, auth(tok));
  assert.equal((await s.post("/api/loja", { slug: "ana", item: "playlist" })).body.error, "estoque");
});
